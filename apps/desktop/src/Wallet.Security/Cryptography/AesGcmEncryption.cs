using System.Security.Cryptography;

namespace Wallet.Security.Cryptography;

public static class AesGcmEncryption
{
    public static byte[] Open(byte[] key, byte[] nonce, byte[] aad, byte[] ciphertext, byte[] tag)
    {
        if (key.Length != 32 || nonce.Length != 12 || tag.Length != 16 || aad.Length == 0)
            throw new ArgumentException("Invalid WLT1 envelope inputs.");
        using var cipher = new AesGcm(key, 16);
        var plaintext = new byte[ciphertext.Length];
        cipher.Decrypt(nonce, ciphertext, tag, plaintext, aad);
        return plaintext;
    }
}
