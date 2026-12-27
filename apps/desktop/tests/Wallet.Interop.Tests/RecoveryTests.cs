using System.Security.Cryptography;
using System.Text.Json;
using System.Buffers.Text;
using Wallet.Security.Cryptography;

static class RecoveryTests
{
    public static void Run()
    {
        using var fixture = JsonDocument.Parse(File.ReadAllBytes(
            Path.Combine(AppContext.BaseDirectory, "vectors", "recovery-wrapper.json")));
        var vector = fixture.RootElement;
        var env = vector.GetProperty("envelope");
        var vault = env.GetProperty("vault_id").GetGuid();
        byte[] Field(string name) => Base64Url.DecodeFromChars(env.GetProperty(name).GetString()!);
        var sample = new RecoveryWrapper(vault, 1, env.GetProperty("wrapper_id").GetGuid(),
            Field("nonce"), Field("ciphertext"), Field("tag"));
        var ikm = Base64Url.DecodeFromChars(vector.GetProperty("hkdf").GetProperty("ikm").GetString()!);
        var root = Base64Url.DecodeFromChars(vector.GetProperty("plaintext").GetString()!);
        if (!sample.Unwrap(ikm, vault, 1).SequenceEqual(root)) throw new Exception("Recovery vector mismatch");

        static void Reject<T>(Action action) where T : Exception
        {
            try { action(); }
            catch (T) { return; }
            throw new Exception("Expected " + typeof(T).Name);
        }
        var secret = RecoveryWrapper.NewSecret();
        var other = RecoveryWrapper.NewSecret();
        try
        {
            var a = RecoveryWrapper.Wrap(root, secret, vault, 1);
            var b = RecoveryWrapper.Wrap(root, secret, vault, 1);
            if (secret.SequenceEqual(other) || a.Wrapper == b.Wrapper || a.Nonce.SequenceEqual(b.Nonce) ||
                !a.Unwrap(secret, vault, 1).SequenceEqual(root)) throw new Exception("Recovery round trip failed");
            Reject<ArgumentException>(() => RecoveryWrapper.Wrap(root, root, vault, 1));
            Reject<ArgumentException>(() => a.Unwrap(new byte[31], vault, 1));
            Reject<InvalidDataException>(() => a.Unwrap(secret, Guid.NewGuid(), 1));
            Reject<InvalidDataException>(() => a.Unwrap(secret, vault, 2));
            Reject<AuthenticationTagMismatchException>(() => a.Unwrap(other, vault, 1));
            Reject<AuthenticationTagMismatchException>(() => (a with { Epoch = 2 }).Unwrap(secret, vault, 2));
            Reject<AuthenticationTagMismatchException>(() => (a with { Wrapper = b.Wrapper }).Unwrap(secret, vault, 1));
            foreach (var bytes in new[] { a.Nonce, a.Ciphertext, a.Tag })
            {
                bytes[0] ^= 1;
                Reject<AuthenticationTagMismatchException>(() => a.Unwrap(secret, vault, 1));
                bytes[0] ^= 1;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(other);
        }
        Console.WriteLine("PASS WLT1 recovery secret generation, fixture, fresh wraps and rejection cases");
    }
}
