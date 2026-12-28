using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;

namespace Wallet.Security.Cryptography;

// Fixed V1 record header. The caller supplies canonical payload bytes.
public sealed record RecordEnvelope(Guid Vault, long Epoch, Guid ObjectId, Guid Revision,
    Guid[] Parents, byte[] Nonce, byte[] Ciphertext, byte[] Tag)
{
    public bool IsTombstone { get; internal init; }
    internal string Kind => IsTombstone ? "tombstone" : "record";

    private static bool Valid(Guid id) => id.Version == 4 && id.Variant is >= 8 and <= 11;

    internal void Validate()
    {
        if (!Valid(Vault) || !Valid(ObjectId) || !Valid(Revision) ||
            Epoch is < 1 or > 9007199254740991 || Parents.Length > 2 || (IsTombstone && Parents.Length != 1) ||
            Parents.Any(p => !Valid(p) || p == Revision) ||
            (Parents.Length == 2 && Parents[0].CompareTo(Parents[1]) >= 0) ||
            Nonce.Length != 12 || Tag.Length != 16 || Ciphertext.Length is < 1 or > 1048576)
            throw new ArgumentException("Invalid WLT1 record.");
    }

    private (byte[] Key, byte[] Aad) Prepare(byte[] root)
    {
        Validate();
        var info = JsonSerializer.SerializeToUtf8Bytes(new object?[] {
            "Wallet/WLT1/payload", Kind, Epoch, ObjectId, Revision, null
        });
        var aad = JsonSerializer.SerializeToUtf8Bytes(new {
            chunk_count = (int?)null, chunk_index = (int?)null, epoch = Epoch, kind = Kind,
            nonce = Base64Url.EncodeToString(Nonce), object_id = ObjectId, parent_ids = Parents,
            revision_id = Revision, suite = "WLT1-A256GCM-HKDF-SHA256", v = 1, vault_id = Vault
        });
        return (HkdfKeyDerivation.Derive(root, Vault.ToByteArray(bigEndian: true), info), aad);
    }

    public static RecordEnvelope Seal(byte[] root, Guid vault, long epoch, Guid objectId,
        Guid[] parents, byte[] payload)
    {
        if (payload.Length is < 1 or > 1048576 || parents.Length > 2)
            throw new ArgumentException("Invalid record size or parent count.");
        RecordPayload.Validate(payload, forWrite: true);
        return Encrypt(root, vault, epoch, objectId, parents, payload, false);
    }

    // The offline writer supports a single parent and no optional deletion reason.
    private static byte[] Deletion(Guid objectId, Guid parent) =>
        JsonSerializer.SerializeToUtf8Bytes(new {
            archived = false, attachment_refs = Array.Empty<object>(),
            fields = new { deleted_object_id = objectId, deleted_revision_refs = new[] { parent } },
            payload_schema = 1, record_type = "tombstone", title = "Deleted"
        });

    public static RecordEnvelope SealDeletion(byte[] root, RecordIdentity current) =>
        Encrypt(root, current.Vault, current.Epoch, current.ObjectId, [current.Revision],
            Deletion(current.ObjectId, current.Revision), true);

    private static RecordEnvelope Encrypt(byte[] root, Guid vault, long epoch, Guid objectId,
        Guid[] parents, byte[] payload, bool tombstone)
    {
        var result = new RecordEnvelope(vault, epoch, objectId, Guid.NewGuid(), [.. parents],
            RandomNumberGenerator.GetBytes(12), new byte[payload.Length], new byte[16]) { IsTombstone = tombstone };
        var (key, aad) = result.Prepare(root);
        try
        {
            using var cipher = new AesGcm(key, 16);
            cipher.Encrypt(result.Nonce, payload, result.Ciphertext, result.Tag, aad);
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public byte[] Open(byte[] root)
    {
        var (key, aad) = Prepare(root);
        try
        {
            var bytes = AesGcmEncryption.Open(key, Nonce, aad, Ciphertext, Tag);
            try
            {
                if (!IsTombstone) RecordPayload.Validate(bytes);
                else if (!bytes.AsSpan().SequenceEqual(Deletion(ObjectId, Parents[0])))
                    throw new InvalidDataException("Invalid deletion target.");
                return bytes;
            }
            catch { CryptographicOperations.ZeroMemory(bytes); throw; }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
}
