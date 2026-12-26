using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;

namespace Wallet.Security.Cryptography;

// In-memory representation of the fixed WLT1 password suite. No plaintext key is persisted.
public sealed record PasswordWrapper(Guid Vault, long Epoch, Guid Wrapper, byte[] Salt,
    byte[] Nonce, byte[] Ciphertext, byte[] Tag)
{
    public static byte[] NewRoot() => RandomNumberGenerator.GetBytes(32);

    private (byte[] Key, byte[] Aad) Prepare(string password)
    {
        if (Salt.Length != 16 || Nonce.Length != 12 || Ciphertext.Length != 32 || Tag.Length != 16)
            throw new ArgumentException("Invalid WLT1 wrapper lengths.");
        // Property order is canonical for this fixed ASCII header.
        var kdf = new { algorithm = "argon2id", iterations = 3, lanes = 4, length = 32,
            memory_kib = 65536, salt = Base64Url.EncodeToString(Salt), version = 19 };
        var aad = JsonSerializer.SerializeToUtf8Bytes(new {
            epoch = Epoch, kdf, nonce = Base64Url.EncodeToString(Nonce),
            suite = "WLT1-A256GCM-HKDF-SHA256", v = 1, vault_id = Vault,
            wrapper_id = Wrapper, wrapper_type = "password"
        });
        return (PasswordWrappingKey.Derive(password, JsonSerializer.SerializeToElement(kdf),
            Vault, Epoch, Wrapper), aad);
    }

    public static PasswordWrapper Wrap(byte[] root, string password, Guid vault, long epoch)
    {
        if (root.Length != 32) throw new ArgumentException("Invalid root length.");
        var result = new PasswordWrapper(vault, epoch, Guid.NewGuid(), RandomNumberGenerator.GetBytes(16),
            RandomNumberGenerator.GetBytes(12), new byte[32], new byte[16]);
        var (key, aad) = result.Prepare(password);
        try
        {
            using var cipher = new AesGcm(key, 16);
            cipher.Encrypt(result.Nonce, root, result.Ciphertext, result.Tag, aad);
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public byte[] Unwrap(string password)
    {
        var (key, aad) = Prepare(password);
        try { return AesGcmEncryption.Open(key, Nonce, aad, Ciphertext, Tag); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
}
