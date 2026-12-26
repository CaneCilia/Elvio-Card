using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;

namespace Wallet.Security.Cryptography;

public static class PasswordWrapperCodec
{
    private static bool Valid(Guid id) => id.Version == 4 && id.Variant is >= 8 and <= 11;

    public static byte[] Encode(PasswordWrapper w)
    {
        if (!Valid(w.Vault) || !Valid(w.Wrapper) || w.Epoch is < 1 or > 9007199254740991 ||
            w.Salt.Length != 16 || w.Nonce.Length != 12 || w.Ciphertext.Length != 32 || w.Tag.Length != 16)
            throw new InvalidDataException("Invalid WLT1 password wrapper.");
        return JsonSerializer.SerializeToUtf8Bytes(new {
            ciphertext = Base64Url.EncodeToString(w.Ciphertext), epoch = w.Epoch,
            kdf = new { algorithm = "argon2id", iterations = 3, lanes = 4, length = 32,
                memory_kib = 65536, salt = Base64Url.EncodeToString(w.Salt), version = 19 },
            nonce = Base64Url.EncodeToString(w.Nonce), suite = "WLT1-A256GCM-HKDF-SHA256",
            tag = Base64Url.EncodeToString(w.Tag), v = 1, vault_id = w.Vault,
            wrapper_id = w.Wrapper, wrapper_type = "password"
        });
    }

    private static PasswordWrapper Decode(byte[] wire, Guid vault, long epoch, Guid wrapper)
    {
        if (wire.Length is < 1 or > 1024) throw new InvalidDataException();
        try
        {
            using var doc = JsonDocument.Parse(wire, new JsonDocumentOptions {
                AllowDuplicateProperties = false, MaxDepth = 2
            });
            var obj = doc.RootElement;
            static byte[] Read(JsonElement parent, string name) =>
                Base64Url.DecodeFromChars(parent.GetProperty(name).GetString() ?? "");
            var value = new PasswordWrapper(vault, epoch, wrapper,
                Read(obj.GetProperty("kdf"), "salt"), Read(obj, "nonce"),
                Read(obj, "ciphertext"), Read(obj, "tag"));
            // Compare all fields, including fixed costs and trusted IDs, before Argon2.
            if (!wire.AsSpan().SequenceEqual(Encode(value))) throw new InvalidDataException();
            return value;
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException
            or ArgumentException or KeyNotFoundException)
        {
            throw new InvalidDataException("Invalid WLT1 password wrapper.");
        }
    }

    // Supply expected IDs and digest independently of the candidate wrapper and record.
    public static byte[] Recover(byte[] wire, string password, Guid expectedWrapper,
        RecordIdentity expectedRecord, byte[] expectedDigest, byte[] record)
    {
        var wrapper = Decode(wire, expectedRecord.Vault, expectedRecord.Epoch, expectedWrapper);
        if (record.Length is < 1 or > 1400000 || expectedDigest.Length != 32)
            throw new InvalidDataException();
        var snapshot = record.ToArray();
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(snapshot), expectedDigest))
            throw new InvalidDataException("Unexpected checkpoint record.");
        var root = wrapper.Unwrap(password);
        try
        {
            var plain = RecordCodec.Open(snapshot, expectedRecord, root);
            CryptographicOperations.ZeroMemory(plain);
            return root;
        }
        catch { CryptographicOperations.ZeroMemory(root); throw; }
    }

    // Local-only initialization checkpoint, independent of user records and portable wrappers.
    public static byte[] LocalCheckpoint(byte[] root, Guid vault, long epoch, Guid wrapper)
    {
        if (!Valid(vault) || !Valid(wrapper) || epoch is < 1 or > 9007199254740991)
            throw new ArgumentException("Invalid checkpoint identity.");
        var info = JsonSerializer.SerializeToUtf8Bytes(new object[] {
            "Wallet/local/root-check/v1", epoch, wrapper
        });
        var check = HkdfKeyDerivation.Derive(root, vault.ToByteArray(bigEndian: true), info);
        try { return SHA256.HashData(check); }
        finally { CryptographicOperations.ZeroMemory(check); }
    }

    public static void VerifyLocal(byte[] wire, string password, Guid vault, long epoch,
        Guid wrapper, byte[] protectedCheckpoint)
    {
        CryptographicOperations.ZeroMemory(RecoverLocal(wire, password, vault, epoch, wrapper, protectedCheckpoint));
    }

    // Ownership of the verified key transfers to the caller, which must clear it when locked.
    public static byte[] RecoverLocal(byte[] wire, string password, Guid vault, long epoch,
        Guid wrapper, byte[] protectedCheckpoint)
    {
        if (protectedCheckpoint.Length != 32) throw new InvalidDataException();
        var root = Decode(wire, vault, epoch, wrapper).Unwrap(password);
        try
        {
            var check = LocalCheckpoint(root, vault, epoch, wrapper);
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(check, protectedCheckpoint))
                    throw new CryptographicException("Vault key verification failed.");
            }
            finally { CryptographicOperations.ZeroMemory(check); }
            return root;
        }
        catch { CryptographicOperations.ZeroMemory(root); throw; }
    }
}
