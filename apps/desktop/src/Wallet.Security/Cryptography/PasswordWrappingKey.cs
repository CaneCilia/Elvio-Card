using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace Wallet.Security.Cryptography;

public static class PasswordWrappingKey
{
    private static readonly UTF8Encoding Strict = new(false, true);

    public static JsonElement NewProfile() => JsonSerializer.SerializeToElement(new
    {
        algorithm = "argon2id", version = 19, memory_kib = 65536,
        iterations = 3, lanes = 4, length = 32,
        salt = System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16))
    });

    private static byte[] Validate(JsonElement profile)
    {
        if (profile.ValueKind != JsonValueKind.Object)
            throw new ArgumentException("Expected a WLT1 KDF object.");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        byte[] salt = new byte[16];
        foreach (var field in profile.EnumerateObject())
        {
            var value = field.Value;
            bool valid = field.Name switch
            {
                "algorithm" => value.ValueKind == JsonValueKind.String && value.ValueEquals("argon2id"),
                "version" => value.GetRawText() == "19",
                "memory_kib" => value.GetRawText() == "65536",
                "iterations" => value.GetRawText() == "3",
                "lanes" => value.GetRawText() == "4",
                "length" => value.GetRawText() == "32",
                "salt" => value.ValueKind == JsonValueKind.String &&
                    value.GetString() is { Length: 22 } encoded &&
                    System.Buffers.Text.Base64Url.TryDecodeFromChars(encoded, salt, out int count) &&
                    count == 16 && System.Buffers.Text.Base64Url.EncodeToString(salt) == encoded,
                _ => false
            };
            if (!valid || !seen.Add(field.Name))
                throw new ArgumentException("Unsupported WLT1 KDF profile.");
        }
        if (seen.Count != 7) throw new ArgumentException("Incomplete WLT1 KDF profile.");
        return salt;
    }

    // Run off the UI thread. Enrollment policy is separate. The caller owns and clears the key.
    public static byte[] Derive(string password, JsonElement profile, Guid vaultId, long epoch, Guid wrapperId)
    {
        var salt = Validate(profile);
        if (epoch is < 1 or > 9007199254740991 || vaultId == Guid.Empty || wrapperId == Guid.Empty)
            throw new ArgumentException("Invalid WLT1 wrapper context.");
        var normalized = password.Normalize(NormalizationForm.FormC);
        if (Strict.GetByteCount(normalized) is 0 or > 1024)
            throw new ArgumentException("Invalid password byte length.");
        var info = JsonSerializer.SerializeToUtf8Bytes(new object[] {
            "Wallet/WLT1/wrap/password", epoch, wrapperId
        });
        var input = new byte[32];
        var bytes = Strict.GetBytes(normalized);
        try
        {
            var generator = new Argon2BytesGenerator();
            generator.Init(new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
                .WithVersion(19).WithMemoryAsKB(65536).WithIterations(3)
                .WithParallelism(4).WithSalt(salt).Build());
            generator.GenerateBytes(bytes, input);
            return HkdfKeyDerivation.Derive(input, vaultId.ToByteArray(bigEndian: true), info);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            CryptographicOperations.ZeroMemory(input);
        }
    }
}
