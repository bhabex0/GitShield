using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace CompanyDmz.Setup;

internal static class WindowsDpapi
{
    private const int CryptProtectUiForbidden = 0x1;

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int Size;
        public IntPtr Data;
    }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptProtectData(
        ref DataBlob input,
        string description,
        ref DataBlob optionalEntropy,
        IntPtr reserved,
        IntPtr prompt,
        int flags,
        out DataBlob output);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptUnprotectData(
        ref DataBlob input,
        IntPtr description,
        ref DataBlob optionalEntropy,
        IntPtr reserved,
        IntPtr prompt,
        int flags,
        out DataBlob output);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr memory);

    private static void ZeroNativeMemory(IntPtr buffer, int length)
    {
        if (buffer == IntPtr.Zero || length <= 0)
        {
            return;
        }
        // SecureZeroMemory is not exported by every Windows compatibility
        // environment used by the installer. Copying a managed zero buffer
        // avoids a fragile native export while still overwriting the
        // unmanaged plaintext before it is released.
        var zeroes = new byte[length];
        try
        {
            CryptographicOperations.ZeroMemory(zeroes);
            Marshal.Copy(zeroes, 0, buffer, length);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(zeroes);
        }
    }

    public static byte[] Protect(byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        var entropy = Encoding.UTF8.GetBytes("CompanyDmz.Setup.Credentials.v1");
        var input = default(DataBlob);
        var output = default(DataBlob);
        var entropyBlob = default(DataBlob);
        var inputBuffer = IntPtr.Zero;
        var entropyBuffer = IntPtr.Zero;
        try
        {
            inputBuffer = Marshal.AllocHGlobal(plaintext.Length);
            Marshal.Copy(plaintext, 0, inputBuffer, plaintext.Length);
            entropyBuffer = Marshal.AllocHGlobal(entropy.Length);
            Marshal.Copy(entropy, 0, entropyBuffer, entropy.Length);
            input.Size = plaintext.Length;
            input.Data = inputBuffer;
            entropyBlob.Size = entropy.Length;
            entropyBlob.Data = entropyBuffer;
            if (!CryptProtectData(
                    ref input,
                    "Company DMZ appliance credentials",
                    ref entropyBlob,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    CryptProtectUiForbidden,
                    out output))
            {
                throw new CryptographicException($"Windows DPAPI protection failed (Win32 {Marshal.GetLastWin32Error()}).");
            }
            var result = new byte[output.Size];
            Marshal.Copy(output.Data, result, 0, output.Size);
            return result;
        }
        finally
        {
            if (output.Data != IntPtr.Zero)
            {
                ZeroNativeMemory(output.Data, output.Size);
                LocalFree(output.Data);
            }
            if (inputBuffer != IntPtr.Zero)
            {
                ZeroNativeMemory(inputBuffer, plaintext.Length);
                Marshal.FreeHGlobal(inputBuffer);
            }
            if (entropyBuffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(entropyBuffer);
            }
        }
    }

    public static byte[] Unprotect(byte[] protectedData)
    {
        ArgumentNullException.ThrowIfNull(protectedData);
        var entropy = Encoding.UTF8.GetBytes("CompanyDmz.Setup.Credentials.v1");
        var input = default(DataBlob);
        var output = default(DataBlob);
        var entropyBlob = default(DataBlob);
        var inputBuffer = IntPtr.Zero;
        var entropyBuffer = IntPtr.Zero;
        try
        {
            inputBuffer = Marshal.AllocHGlobal(protectedData.Length);
            Marshal.Copy(protectedData, 0, inputBuffer, protectedData.Length);
            entropyBuffer = Marshal.AllocHGlobal(entropy.Length);
            Marshal.Copy(entropy, 0, entropyBuffer, entropy.Length);
            input.Size = protectedData.Length;
            input.Data = inputBuffer;
            entropyBlob.Size = entropy.Length;
            entropyBlob.Data = entropyBuffer;
            if (!CryptUnprotectData(
                    ref input,
                    IntPtr.Zero,
                    ref entropyBlob,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    CryptProtectUiForbidden,
                    out output))
            {
                throw new CryptographicException($"Windows DPAPI decryption failed (Win32 {Marshal.GetLastWin32Error()}).");
            }
            var result = new byte[output.Size];
            Marshal.Copy(output.Data, result, 0, output.Size);
            return result;
        }
        finally
        {
            if (output.Data != IntPtr.Zero)
            {
                ZeroNativeMemory(output.Data, output.Size);
                LocalFree(output.Data);
            }
            if (inputBuffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(inputBuffer);
            }
            if (entropyBuffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(entropyBuffer);
            }
        }
    }
}

internal sealed class CredentialStore
{
    private readonly string _path;

    public CredentialStore(string path)
    {
        _path = path;
    }

    public CredentialDocument Load()
    {
        if (!File.Exists(_path))
        {
            return new CredentialDocument();
        }
        SecureFiles.EnsureRegularFile(_path, "protected credential receipt");
        var protectedBytes = SecureFiles.ReadBoundedFile(
            _path,
            1024 * 1024,
            "protected credential receipt");
        var plaintext = WindowsDpapi.Unprotect(protectedBytes);
        try
        {
            var document = JsonSerializer.Deserialize<CredentialDocument>(plaintext, JsonDefaults.Options)
                ?? new CredentialDocument();
            if (document.SchemaVersion is < 1 or > 3)
            {
                throw new InvalidDataException("The protected credential receipt schema version is not supported.");
            }
            document.SchemaVersion = 3;
            document.Appliances = new Dictionary<string, VariantCredentials>(
                document.Appliances ?? new Dictionary<string, VariantCredentials>(),
                StringComparer.OrdinalIgnoreCase);
            document.PendingAppliances = new Dictionary<string, VariantCredentials>(
                document.PendingAppliances ?? new Dictionary<string, VariantCredentials>(),
                StringComparer.OrdinalIgnoreCase);
            return document;
        }
        catch (JsonException exception)
        {
            throw new InvalidDataException("The protected credential receipt is corrupt.", exception);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public void Save(CredentialDocument document)
    {
        if (document.Appliances.Count == 0 && document.PendingAppliances.Count == 0)
        {
            if (!SecureFiles.DeleteFile(_path))
            {
                throw new IOException("The empty protected credential receipt could not be removed.");
            }
            return;
        }
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(document, JsonDefaults.Options);
        byte[] protectedBytes;
        try
        {
            protectedBytes = WindowsDpapi.Protect(plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }

        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        var temporary = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(
                       temporary,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None,
                       4096,
                       FileOptions.WriteThrough))
            {
                stream.Write(protectedBytes);
                stream.Flush(flushToDisk: true);
            }
            SecureFiles.ProtectFile(temporary);
            File.Move(temporary, _path, true);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
            CryptographicOperations.ZeroMemory(protectedBytes);
        }
    }
}

internal static class CredentialGenerator
{
    private const string PasswordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+-_=@";
    private const string TokenAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    public static string Password(int length = 28)
    {
        if (length < 16)
        {
            throw new ArgumentOutOfRangeException(nameof(length));
        }
        var characters = new char[length];
        for (var index = 0; index < characters.Length; index++)
        {
            characters[index] = PasswordAlphabet[RandomNumberGenerator.GetInt32(PasswordAlphabet.Length)];
        }
        characters[0] = "ABCDEFGHJKLMNPQRSTUVWXYZ"[RandomNumberGenerator.GetInt32(24)];
        characters[1] = "abcdefghijkmnopqrstuvwxyz"[RandomNumberGenerator.GetInt32(24)];
        characters[2] = "23456789"[RandomNumberGenerator.GetInt32(8)];
        characters[3] = "!#%+-_=@"[RandomNumberGenerator.GetInt32(8)];
        return new string(characters);
    }

    public static string Token(int bytes = 32) => Base64Url(RandomNumberGenerator.GetBytes(bytes));

    public static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes)
        .TrimEnd('=')
        .Replace('+', '-')
        .Replace('/', '_');

    public static string HashPortalPassword(string password)
    {
        const int iterations = 210_000;
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            salt,
            iterations,
            HashAlgorithmName.SHA256,
            32);
        return string.Join('$', "pbkdf2-sha256", iterations, Convert.ToBase64String(salt), Convert.ToBase64String(hash));
    }
}
