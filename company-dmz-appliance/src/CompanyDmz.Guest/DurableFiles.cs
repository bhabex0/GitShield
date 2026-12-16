using System.Runtime.InteropServices;

namespace CompanyDmz.Guest;

internal enum DurablePublicationStatus
{
    Published,
    AlreadyPublished,
    CommittedWithWarning,
}

internal sealed record DurablePublicationResult(
    DurablePublicationStatus Status,
    string? Warning = null)
{
    public bool DestinationExists => Status != DurablePublicationStatus.Published
        || Warning is not null;
}

internal sealed record DurableOperationResult(bool Committed, string? Warning = null)
{
    public bool IsDurable => Committed && Warning is null;
}

internal sealed class DurableCommitException(string operation, string warning)
    : IOException($"The {operation} was committed, but its durability could not be confirmed: {warning}")
{
    public bool Committed => true;
    public string Warning { get; } = warning;
}

internal static class DurableFiles
{
    private const int MoveFileReplaceExisting = 0x1;
    private const int MoveFileWriteThrough = 0x8;
    private const int ErrorAlreadyExists = 183;
    private const int ErrorFileExists = 80;
    private const int UnixFileExists = 17;
    private const int O_RDONLY = 0;
    private const int O_DIRECTORY = 0x10000;

    public static DurablePublicationResult PublishNew(string temporaryPath, string destinationPath)
    {
        if (OperatingSystem.IsWindows())
        {
            if (MoveFileEx(temporaryPath, destinationPath, MoveFileWriteThrough))
            {
                return new DurablePublicationResult(DurablePublicationStatus.Published);
            }
            var error = Marshal.GetLastWin32Error();
            if (error is ErrorAlreadyExists or ErrorFileExists)
            {
                if (File.Exists(destinationPath))
                {
                    return new DurablePublicationResult(DurablePublicationStatus.AlreadyPublished);
                }
                throw new IOException(
                    "The durable file publication reported an existing destination, but the destination could not be reconciled.");
            }
            throw new IOException(
                "The durable file publication failed with Win32 error " + error + ".");
        }

        if (link(temporaryPath, destinationPath) != 0)
        {
            var error = Marshal.GetLastWin32Error();
            if (error == UnixFileExists)
            {
                if (File.Exists(destinationPath))
                {
                    return new DurablePublicationResult(DurablePublicationStatus.AlreadyPublished);
                }
                throw new IOException(
                    "The durable file publication reported an existing destination, but the destination could not be reconciled.");
            }
            throw new IOException(
                "The durable file publication failed with errno " + error + ".");
        }

        // The hard link is the commit point. Everything after this point must
        // be reported as a committed warning rather than as a failed publish.
        string? warning = null;
        if (unlink(temporaryPath) != 0)
        {
            warning = "The temporary publication name could not be removed (errno "
                + Marshal.GetLastWin32Error() + ").";
        }
        try
        {
            FlushDirectory(Path.GetDirectoryName(destinationPath)!);
        }
        catch (IOException exception)
        {
            warning = CombineWarnings(warning, exception.Message);
        }
        return new DurablePublicationResult(
            warning is null
                ? DurablePublicationStatus.Published
                : DurablePublicationStatus.CommittedWithWarning,
            warning);
    }

    public static DurableOperationResult Replace(string temporaryPath, string destinationPath)
    {
        if (OperatingSystem.IsWindows())
        {
            if (!MoveFileEx(
                    temporaryPath,
                    destinationPath,
                    MoveFileReplaceExisting | MoveFileWriteThrough))
            {
                var error = Marshal.GetLastWin32Error();
                throw new IOException(
                    "The durable file replacement failed with Win32 error " + error + ".");
            }
            return new DurableOperationResult(Committed: true);
        }

        if (rename(temporaryPath, destinationPath) != 0)
        {
            var error = Marshal.GetLastWin32Error();
            throw new IOException(
                "The durable file replacement failed with errno " + error + ".");
        }

        // The rename is the commit point. A directory-sync failure means the
        // replacement is present but crash durability was not confirmed.
        try
        {
            FlushDirectory(Path.GetDirectoryName(destinationPath)!);
            return new DurableOperationResult(Committed: true);
        }
        catch (IOException exception)
        {
            return new DurableOperationResult(Committed: true, exception.Message);
        }
    }

    public static void EnsureDurable(DurableOperationResult result, string operation)
    {
        if (!result.Committed)
        {
            throw new IOException("The " + operation + " was not committed.");
        }
        if (result.Warning is not null)
        {
            throw new DurableCommitException(operation, result.Warning);
        }
    }

    private static string CombineWarnings(string? first, string second)
    {
        return string.IsNullOrWhiteSpace(first) ? second : first + " " + second;
    }

    private static void FlushDirectory(string path)
    {
        var descriptor = open(path, O_RDONLY | O_DIRECTORY);
        if (descriptor < 0)
        {
            var error = Marshal.GetLastWin32Error();
            throw new IOException("The parent directory could not be opened with errno " + error + ".");
        }
        try
        {
            if (fsync(descriptor) != 0)
            {
                var error = Marshal.GetLastWin32Error();
                throw new IOException("The parent directory could not be synced with errno " + error + ".");
            }
        }
        finally
        {
            close(descriptor);
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileEx(
        string existingFileName,
        string newFileName,
        int flags);

    [DllImport("libc", EntryPoint = "link", SetLastError = true)]
    private static extern int link(string oldPath, string newPath);

    [DllImport("libc", EntryPoint = "unlink", SetLastError = true)]
    private static extern int unlink(string path);

    [DllImport("libc", EntryPoint = "rename", SetLastError = true)]
    private static extern int rename(string oldPath, string newPath);

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int open(string path, int flags);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int fsync(int descriptor);

    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int close(int descriptor);
}
