using System.Security.Cryptography;

namespace Wallet.Security.Cryptography;

public static class HkdfKeyDerivation
{
    // Callers supply the network-order UUID and canonical WLT1 context bytes.
    public static byte[] Derive(byte[] input, byte[] vaultId, byte[] info)
    {
        if (input.Length != 32 || vaultId.Length != 16 || info.Length == 0)
            throw new ArgumentException("Invalid WLT1 derivation inputs.");
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, input, 32, vaultId, info);
    }
}
