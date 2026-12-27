using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;

namespace Wallet.Security.Cryptography;

// In-memory WLT1 recovery wrapper. Callers own and must clear secrets and recovered roots.
public sealed record RecoveryWrapper(Guid Vault, long Epoch, Guid Wrapper,
    byte[] Nonce, byte[] Ciphertext, byte[] Tag)
{
    public static byte[] NewSecret() => RandomNumberGenerator.GetBytes(32);

    private (byte[] Key, byte[] Aad) Prepare(byte[] secret)
    {
        if (Vault == Guid.Empty || Wrapper == Guid.Empty || Epoch is < 1 or > 9007199254740991 ||
            Nonce.Length != 12 || Ciphertext.Length != 32 || Tag.Length != 16 || secret.Length != 32)
            throw new ArgumentException("Invalid WLT1 recovery parameters.");
        var info = JsonSerializer.SerializeToUtf8Bytes(new object[] {
            "Wallet/WLT1/wrap/recovery", Epoch, Wrapper
        });
        var aad = JsonSerializer.SerializeToUtf8Bytes(new {
            epoch = Epoch, kdf = new { algorithm = "raw" }, nonce = Base64Url.EncodeToString(Nonce),
            suite = "WLT1-A256GCM-HKDF-SHA256", v = 1, vault_id = Vault,
            wrapper_id = Wrapper, wrapper_type = "recovery"
        });
        return (HkdfKeyDerivation.Derive(secret, Vault.ToByteArray(bigEndian: true), info), aad);
    }

    public static RecoveryWrapper Wrap(byte[] root, byte[] secret, Guid vault, long epoch)
    {
        if (root.Length != 32 || CryptographicOperations.FixedTimeEquals(root, secret))
            throw new ArgumentException("An independent root and recovery secret are required.");
        var result = new RecoveryWrapper(vault, epoch, Guid.NewGuid(),
            RandomNumberGenerator.GetBytes(12), new byte[32], new byte[16]);
        var (key, aad) = result.Prepare(secret);
        try
        {
            using var cipher = new AesGcm(key, 16);
            cipher.Encrypt(result.Nonce, root, result.Ciphertext, result.Tag, aad);
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    // The caller must still authenticate vault contents before accepting the root.
    public byte[] Unwrap(byte[] secret, Guid expectedVault, long expectedEpoch)
    {
        if (Vault != expectedVault || Epoch != expectedEpoch)
            throw new InvalidDataException("Unexpected recovery identity.");
        var (key, aad) = Prepare(secret);
        try { return AesGcmEncryption.Open(key, Nonce, aad, Ciphertext, Tag); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
}
