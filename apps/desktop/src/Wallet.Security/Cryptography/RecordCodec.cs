using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;

namespace Wallet.Security.Cryptography;

public readonly record struct RecordIdentity(Guid Vault, long Epoch, Guid ObjectId, Guid Revision);

// Only local V1 records. Remote data additionally requires device authorization and a signature.
public static class RecordCodec
{
    public static byte[] Encode(RecordEnvelope record)
    {
        record.Validate();
        return JsonSerializer.SerializeToUtf8Bytes(new {
            chunk_count = (int?)null, chunk_index = (int?)null,
            ciphertext = Base64Url.EncodeToString(record.Ciphertext), epoch = record.Epoch,
            kind = record.Kind, nonce = Base64Url.EncodeToString(record.Nonce),
            object_id = record.ObjectId, parent_ids = record.Parents, revision_id = record.Revision,
            suite = "WLT1-A256GCM-HKDF-SHA256", tag = Base64Url.EncodeToString(record.Tag),
            v = 1, vault_id = record.Vault
        });
    }

    private static RecordEnvelope Decode(byte[] wire, RecordIdentity expected, bool allowDeletion)
    {
        if (wire.Length is < 1 or > 1400000) throw new InvalidDataException();
        using var doc = JsonDocument.Parse(wire, new JsonDocumentOptions {
            AllowDuplicateProperties = false, MaxDepth = 2
        });
        var obj = doc.RootElement;
        JsonElement Field(string name) => obj.TryGetProperty(name, out var value)
            ? value : throw new InvalidDataException();
        byte[] Bytes(string name, int max)
        {
            var value = Field(name).GetString();
            if (value is null || value.Length > max) throw new InvalidDataException();
            return Base64Url.DecodeFromChars(value);
        }
        if (obj.ValueKind != JsonValueKind.Object) throw new InvalidDataException();
        var deleted = allowDeletion && Field("kind").GetString() == "tombstone";
        if (obj.GetPropertyCount() != 13 ||
            Field("v").GetInt32() != 1 || Field("suite").GetString() != "WLT1-A256GCM-HKDF-SHA256" ||
            (!deleted && Field("kind").GetString() != "record") || Field("chunk_count").ValueKind != JsonValueKind.Null ||
            Field("chunk_index").ValueKind != JsonValueKind.Null || Field("parent_ids").GetArrayLength() > 2)
            throw new InvalidDataException();
        var identity = new RecordIdentity(Field("vault_id").GetGuid(), Field("epoch").GetInt64(),
            Field("object_id").GetGuid(), Field("revision_id").GetGuid());
        if (identity != expected) throw new InvalidDataException();
        var record = new RecordEnvelope(identity.Vault, identity.Epoch, identity.ObjectId, identity.Revision,
            Field("parent_ids").EnumerateArray().Select(p => p.GetGuid()).ToArray(),
            Bytes("nonce", 16), Bytes("ciphertext", 1398102), Bytes("tag", 22)) { IsTombstone = deleted };
        // Exact comparison rejects alternative UUID spellings, base64 aliases and non-JCS JSON.
        if (!wire.AsSpan().SequenceEqual(Encode(record))) throw new InvalidDataException();
        return record;
    }

    public static byte[] Open(byte[] wire, RecordIdentity expected, byte[] root) =>
        OpenRevision(wire, expected, root, false) ?? throw new InvalidDataException();

    // Null denotes an authenticated local deletion. A malformed or altered envelope always throws.
    public static byte[]? OpenRevision(byte[] wire, RecordIdentity expected, byte[] root, bool allowDeletion = true)
        => OpenChecked(wire, expected, root, allowDeletion, null);

    public static byte[]? OpenLocalHead(byte[] wire, RecordIdentity expected, byte[] root, Guid? parent)
        => OpenChecked(wire, expected, root, true, parent.HasValue ? [parent.Value] : []);

    private static byte[]? OpenChecked(byte[] wire, RecordIdentity expected, byte[] root,
        bool allowDeletion, Guid[]? parents)
    {
        try
        {
            var revision = Decode(wire, expected, allowDeletion);
            if (parents != null && !revision.Parents.SequenceEqual(parents)) throw new InvalidDataException();
            var plain = revision.Open(root);
            if (!revision.IsTombstone) return plain;
            CryptographicOperations.ZeroMemory(plain);
            return null;
        }
        catch (Exception e) when (e is JsonException or FormatException or ArgumentException
            or InvalidOperationException or InvalidDataException)
        {
            throw new InvalidDataException("Invalid WLT1 record.");
        }
    }
}
