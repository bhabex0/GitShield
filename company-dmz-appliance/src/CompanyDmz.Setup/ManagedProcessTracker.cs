using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace CompanyDmz.Setup;

internal sealed record ManagedLaunchRecord(int ProcessId, DateTimeOffset LaunchedUtc, string VmName);

internal static partial class ManagedProcessTracker
{
    private const uint Th32csSnapProcess = 0x00000002;
    private const int InvalidHandleValue = -1;
    private const int MaximumLogBytes = 16 * 1024 * 1024;
    private const int MaximumLogHeaderBytes = 64 * 1024;
    private const int MaximumProcessTreeEntries = 32;
    private const int ProcessNameMatchMilliseconds = 2_000;
    private const int LaunchTimeMatchSeconds = 15;

    public static IReadOnlyList<ManagedProcessIdentity> Capture(
        string serviceLogPath,
        string vmName,
        DateTimeOffset minimumStartUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceLogPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(vmName);
        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        IReadOnlyList<ManagedProcessIdentity> best = [];
        DateTimeOffset? firstSuccessfulCaptureUtc = null;
        while (DateTimeOffset.UtcNow < deadline)
        {
            try
            {
                var logText = ReadServiceLog(serviceLogPath);
                var launch = ParseLaunchRecord(logText, vmName);
                if (launch is not null)
                {
                    var captured = CaptureProcessTree(launch, minimumStartUtc);
                    if (captured.Count > 0)
                    {
                        firstSuccessfulCaptureUtc ??= DateTimeOffset.UtcNow;
                        if (captured.Count >= best.Count)
                        {
                            best = captured;
                        }
                        // VirtualBox can create additional headless workers a
                        // few hundred milliseconds after the root process.
                        // Observe the tree for one second so cleanup retains
                        // every verified member without delaying indefinitely.
                        if (DateTimeOffset.UtcNow - firstSuccessfulCaptureUtc.Value
                            >= TimeSpan.FromSeconds(1))
                        {
                            return best;
                        }
                    }
                }
            }
            catch (Exception exception) when (
                exception is IOException or UnauthorizedAccessException or Win32Exception)
            {
            }
            Thread.Sleep(100);
        }
        return best;
    }

    public static void Terminate(IReadOnlyList<ManagedProcessIdentity> identities)
    {
        if (identities.Count == 0)
        {
            return;
        }
        if (identities.Count > MaximumProcessTreeEntries)
        {
            throw new InvalidOperationException(
                "The tracked VirtualBox process tree exceeds the permitted entry count.");
        }

        var ordered = identities
            .OrderByDescending(identity => ProcessDepth(identity, identities))
            .ThenBy(identity => identity.ProcessId)
            .ToArray();
        var failures = new List<string>();
        foreach (var identity in ordered)
        {
            Process? process = null;
            try
            {
                process = Process.GetProcessById(identity.ProcessId);
                process.Refresh();
                if (process.HasExited)
                {
                    continue;
                }
                if (!MatchesIdentity(identity, process))
                {
                    // The PID was reused for a different process. Never kill
                    // it merely because an old protected state entry exists.
                    continue;
                }
                process.Kill(entireProcessTree: false);
            }
            catch (ArgumentException)
            {
                // The verified process already exited.
            }
            catch (InvalidOperationException exception)
            {
                failures.Add("PID " + identity.ProcessId + ": " + exception.Message);
            }
            catch (Win32Exception exception)
            {
                failures.Add("PID " + identity.ProcessId + ": " + exception.Message);
            }
            finally
            {
                process?.Dispose();
            }
        }

        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        while (DateTimeOffset.UtcNow < deadline)
        {
            var remaining = false;
            foreach (var identity in ordered)
            {
                Process? process = null;
                try
                {
                    process = Process.GetProcessById(identity.ProcessId);
                    process.Refresh();
                    if (!process.HasExited && MatchesIdentity(identity, process))
                    {
                        remaining = true;
                        break;
                    }
                }
                catch (ArgumentException)
                {
                }
                catch (InvalidOperationException)
                {
                }
                finally
                {
                    process?.Dispose();
                }
            }
            if (!remaining)
            {
                break;
            }
            Thread.Sleep(100);
        }

        foreach (var identity in ordered)
        {
            Process? process = null;
            try
            {
                process = Process.GetProcessById(identity.ProcessId);
                process.Refresh();
                if (!process.HasExited && MatchesIdentity(identity, process))
                {
                    failures.Add("PID " + identity.ProcessId + " remained alive after termination.");
                }
            }
            catch (ArgumentException)
            {
            }
            catch (InvalidOperationException)
            {
            }
            finally
            {
                process?.Dispose();
            }
        }
        if (failures.Count > 0)
        {
            throw new InvalidOperationException(
                "A verified managed VirtualBox process could not be terminated: "
                + string.Join(" ", failures));
        }
    }

    internal static ManagedLaunchRecord? ParseLaunchRecord(string logText, string vmName)
    {
        ArgumentNullException.ThrowIfNull(logText);
        ArgumentException.ThrowIfNullOrWhiteSpace(vmName);
        DateTimeOffset? logOpenedUtc = null;
        ManagedLaunchRecord? result = null;
        foreach (var rawLine in logText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var openedMatch = LogOpenedRegex().Match(rawLine);
            if (openedMatch.Success
                && DateTimeOffset.TryParse(
                    openedMatch.Groups["timestamp"].Value,
                    System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.AssumeUniversal
                        | System.Globalization.DateTimeStyles.AdjustToUniversal,
                    out var openedUtc))
            {
                logOpenedUtc = openedUtc;
            }

            var launchMatch = LaunchedVmRegex().Match(rawLine);
            if (!launchMatch.Success
                || !string.Equals(
                    launchMatch.Groups["name"].Value.Trim(),
                    vmName,
                    StringComparison.Ordinal))
            {
                continue;
            }
            if (!int.TryParse(launchMatch.Groups["pid"].Value, out var processId)
                || processId <= 0
                || !TimeSpan.TryParse(
                    launchMatch.Groups["elapsed"].Value,
                    System.Globalization.CultureInfo.InvariantCulture,
                    out var elapsed)
                || logOpenedUtc is null)
            {
                continue;
            }
            result = new ManagedLaunchRecord(processId, logOpenedUtc.Value + elapsed, vmName);
        }
        return result;
    }

    internal static bool MatchesIdentity(ManagedProcessIdentity identity, Process process)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(process);
        if (!string.Equals(
                process.ProcessName,
                "VBoxHeadless",
                StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        DateTimeOffset startedUtc;
        try
        {
            startedUtc = new DateTimeOffset(process.StartTime.ToUniversalTime(), TimeSpan.Zero);
        }
        catch (InvalidOperationException)
        {
            return false;
        }
        return Math.Abs((startedUtc - identity.StartedUtc).TotalMilliseconds)
            <= ProcessNameMatchMilliseconds;
    }

    private static IReadOnlyList<ManagedProcessIdentity> CaptureProcessTree(
        ManagedLaunchRecord launch,
        DateTimeOffset minimumStartUtc)
    {
        var entries = SnapshotProcesses();
        var root = entries.FirstOrDefault(entry => entry.ProcessId == launch.ProcessId);
        if (root is null
            || !string.Equals(root.Name, "VBoxHeadless.exe", StringComparison.OrdinalIgnoreCase))
        {
            return [];
        }

        var descendants = Descendants(entries, checked((uint)launch.ProcessId));
        if (descendants.Count > MaximumProcessTreeEntries)
        {
            return [];
        }
        var identities = new List<ManagedProcessIdentity>();
        foreach (var entry in descendants)
        {
            if (!string.Equals(entry.Name, "VBoxHeadless.exe", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            Process? process = null;
            try
            {
                process = Process.GetProcessById((int)entry.ProcessId);
                process.Refresh();
                if (process.HasExited)
                {
                    continue;
                }
                var startedUtc = new DateTimeOffset(
                    process.StartTime.ToUniversalTime(),
                    TimeSpan.Zero);
                if (entry.ProcessId == launch.ProcessId)
                {
                    if (startedUtc < minimumStartUtc
                        || Math.Abs((startedUtc - launch.LaunchedUtc).TotalSeconds)
                            > LaunchTimeMatchSeconds)
                    {
                        return [];
                    }
                }
                else if (startedUtc < launch.LaunchedUtc.AddSeconds(-LaunchTimeMatchSeconds)
                    || startedUtc > launch.LaunchedUtc.AddSeconds(30))
                {
                    continue;
                }
                identities.Add(new ManagedProcessIdentity
                {
                    ProcessId = checked((int)entry.ProcessId),
                    ParentProcessId = checked((int)entry.ParentProcessId),
                    StartedUtc = startedUtc,
                });
            }
            catch (ArgumentException)
            {
            }
            catch (InvalidOperationException)
            {
            }
            finally
            {
                process?.Dispose();
            }
        }
        return identities
            .OrderBy(identity => identity.ProcessId)
            .ToArray();
    }

    private static List<ProcessEntry> Descendants(
        IReadOnlyList<ProcessEntry> entries,
        uint rootProcessId)
    {
        var result = new List<ProcessEntry>();
        var pending = new Queue<uint>();
        var seen = new HashSet<uint>();
        var root = entries.FirstOrDefault(entry => entry.ProcessId == rootProcessId);
        if (root is not null)
        {
            result.Add(root);
        }
        pending.Enqueue(rootProcessId);
        while (pending.Count > 0 && result.Count <= MaximumProcessTreeEntries)
        {
            var parent = pending.Dequeue();
            if (!seen.Add(parent))
            {
                continue;
            }
            foreach (var entry in entries)
            {
                if (entry.ParentProcessId != parent)
                {
                    continue;
                }
                result.Add(entry);
                pending.Enqueue(entry.ProcessId);
            }
        }
        return result;
    }

    private static int ProcessDepth(
        ManagedProcessIdentity identity,
        IReadOnlyList<ManagedProcessIdentity> identities)
    {
        var depth = 0;
        var current = identity;
        var visited = new HashSet<int>();
        while (visited.Add(current.ProcessId))
        {
            var parent = identities.FirstOrDefault(candidate =>
                candidate.ProcessId == current.ParentProcessId);
            if (parent is null)
            {
                break;
            }
            depth++;
            current = parent;
        }
        return depth;
    }

    private static string ReadServiceLog(string path)
    {
        if (!File.Exists(path))
        {
            return string.Empty;
        }
        SecureFiles.EnsureRegularFile(path, "VirtualBox service log");
        using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            4096,
            FileOptions.SequentialScan);
        if (stream.Length <= MaximumLogBytes)
        {
            return ReadText(stream, stream.Length);
        }

        // Preserve the service-open timestamp from the beginning of the log
        // and launch records from the bounded tail. VirtualBox rotates this
        // log, but a long-running service can still exceed the bound.
        var header = new byte[Math.Min(MaximumLogHeaderBytes, stream.Length)];
        stream.ReadExactly(header);
        stream.Position = Math.Max(0, stream.Length - MaximumLogBytes);
        var tail = new byte[checked((int)(stream.Length - stream.Position))];
        stream.ReadExactly(tail);
        return Encoding.UTF8.GetString(header) + Environment.NewLine
            + Encoding.UTF8.GetString(tail);
    }

    private static string ReadText(Stream stream, long length)
    {
        var bytes = new byte[checked((int)length)];
        stream.ReadExactly(bytes);
        return Encoding.UTF8.GetString(bytes);
    }

    private static IReadOnlyList<ProcessEntry> SnapshotProcesses()
    {
        var snapshot = CreateToolhelp32Snapshot(Th32csSnapProcess, 0);
        if (snapshot == InvalidHandleValue)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        try
        {
            var entry = new PROCESSENTRY32
            {
                dwSize = checked((uint)Marshal.SizeOf<PROCESSENTRY32>()),
                szExeFile = string.Empty,
            };
            var result = new List<ProcessEntry>();
            if (!Process32First(snapshot, ref entry))
            {
                return result;
            }
            do
            {
                result.Add(new ProcessEntry(
                    entry.th32ProcessID,
                    entry.th32ParentProcessID,
                    entry.szExeFile));
            }
            while (Process32Next(snapshot, ref entry));
            return result;
        }
        finally
        {
            CloseHandle(snapshot);
        }
    }

    private sealed record ProcessEntry(uint ProcessId, uint ParentProcessId, string Name);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32First(IntPtr snapshot, ref PROCESSENTRY32 entry);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32Next(IntPtr snapshot, ref PROCESSENTRY32 entry);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [GeneratedRegex(@"Log opened\s+(?<timestamp>\S+)", RegexOptions.CultureInvariant)]
    private static partial Regex LogOpenedRegex();

    [GeneratedRegex(
        @"^(?<elapsed>\d{2,}:[0-5]\d:[0-5]\d(?:\.\d+)?)\s+Launched VM:\s+\d+\s+pid:\s+(?<pid>\d+)\s+\(0x[0-9A-Fa-f]+\)\s+frontend:\s+headless\s+name:\s+(?<name>.+?)\s*$",
        RegexOptions.CultureInvariant)]
    private static partial Regex LaunchedVmRegex();
}
