namespace CompanyDmz.Guest;

internal sealed record StorageUsage(int Entries, long Bytes);

internal static class StorageQuota
{
    internal const int MaxAcknowledgementEntries = 2048;
    internal const long MaxAcknowledgementBytes = 32L * 1024 * 1024;
    internal const string LockFileName = ".storage-quota.lock";
    private const int MaximumTraversalDepth = 32;

    public static StorageUsage Measure(string root)
    {
        if (!Directory.Exists(root))
        {
            return new StorageUsage(Entries: 0, Bytes: 0);
        }

        var entries = 0;
        long bytes = 0;
        MeasureDirectory(new DirectoryInfo(root), depth: 0, ref entries, ref bytes);
        return new StorageUsage(entries, bytes);
    }

    public static FileStream AcquireExclusiveLock(string root) =>
        AcquireExclusiveLock(root, Path.Combine(root, LockFileName));

    public static FileStream AcquireExclusiveLock(string root, string lockFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        ArgumentException.ThrowIfNullOrWhiteSpace(lockFilePath);
        Directory.CreateDirectory(root);
        var parent = Path.GetDirectoryName(Path.GetFullPath(lockFilePath));
        if (!string.IsNullOrWhiteSpace(parent))
        {
            Directory.CreateDirectory(parent);
        }
        var path = Path.GetFullPath(lockFilePath);
        var deadline = DateTimeOffset.UtcNow.AddSeconds(10);
        while (true)
        {
            try
            {
                if (File.Exists(path)
                    && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                {
                    throw new InvalidDataException(
                        "The acknowledgement-storage lock cannot be a reparse point.");
                }
                var stream = new FileStream(
                    path,
                    FileMode.OpenOrCreate,
                    FileAccess.ReadWrite,
                    FileShare.None,
                    1,
                    FileOptions.None);
                if (!OperatingSystem.IsWindows())
                {
                    File.SetUnixFileMode(
                        path,
                        UnixFileMode.UserRead | UnixFileMode.UserWrite |
                        UnixFileMode.GroupRead | UnixFileMode.GroupWrite);
                }
                return stream;
            }
            catch (IOException) when (DateTimeOffset.UtcNow < deadline)
            {
                Thread.Sleep(25);
            }
        }
    }

    public static void EnsureWithinLimits(
        string root,
        int additionalEntries,
        long additionalBytes,
        string operation)
    {
        if (additionalEntries < 0 || additionalBytes < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(additionalEntries));
        }
        var usage = Measure(root);
        if (usage.Entries + additionalEntries > MaxAcknowledgementEntries
            || usage.Bytes + additionalBytes > MaxAcknowledgementBytes)
        {
            throw new IOException(
                $"The {operation} was refused because the acknowledgement-storage quota would be exceeded.");
        }
    }

    private static void MeasureDirectory(
        DirectoryInfo directory,
        int depth,
        ref int entries,
        ref long bytes)
    {
        if (depth > MaximumTraversalDepth)
        {
            throw new IOException("The acknowledgement-storage directory exceeds the permitted traversal depth.");
        }

        foreach (var entry in directory.EnumerateFileSystemInfos())
        {
            entries++;
            if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                // A reparse point is counted as an entry but is never traversed.
                // Its target size is therefore never trusted for quota accounting.
                continue;
            }
            if (entry is DirectoryInfo child)
            {
                MeasureDirectory(child, depth + 1, ref entries, ref bytes);
                continue;
            }
            if (entry is FileInfo file)
            {
                bytes += file.Length;
            }
        }
    }
}
