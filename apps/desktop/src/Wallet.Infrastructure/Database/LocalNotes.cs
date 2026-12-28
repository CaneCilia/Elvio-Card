using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Wallet.Security.Cryptography;

namespace Wallet.Infrastructure.Database;

public enum VaultItemKind { Note, Login, Identity, Payment }

public sealed record NoteSummary(RecordIdentity Identity, string Title, VaultItemKind Kind = VaultItemKind.Note)
{
    public bool IsCredential => Kind == VaultItemKind.Login;
}

public sealed class CredentialDetails(string username, string password)
{
    public string Username { get; } = username;
    public string Password { get; } = password;
}

// The Windows test vault accepts the supported editor profiles only.
[SupportedOSPlatform("windows")]
public sealed partial class LocalNotes : IDisposable
{
    private readonly VaultSession session;
    private readonly string directory;
    private readonly Guid vault;
    private LocalNotes(VaultSession session, string folder, Guid id) =>
        (this.session, directory, vault) = (session, folder, id);

    public static LocalNotes Open(string folder, string password, string? confirmation = null)
    {
        folder = Path.GetFullPath(folder);
        Guid id;
        if (confirmation != null)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(folder)!);
            id = SqlCipherDatabase.Create(folder, password, confirmation);
        }
        else id = SqlCipherDatabase.LocalVaultId(folder);
        return new LocalNotes(SqlCipherDatabase.Unlock(folder, id, password), folder, id);
    }

    private static VaultItemKind Kind(JsonElement obj) => obj.GetProperty("record_type").GetString() switch
    {
        "document" => VaultItemKind.Note,
        "credential" => VaultItemKind.Login,
        "identity" => VaultItemKind.Identity,
        "payment_reference" => VaultItemKind.Payment,
        _ => throw new NotSupportedException("Unsupported record type.")
    };

    public NoteSummary[] List() => session.List((id, bytes) =>
        Read(bytes, obj => new NoteSummary(id, obj.GetProperty("title").GetString()!, Kind(obj)))).ToArray();

    public static NoteSummary[] FilterTitles(NoteSummary[] rows, string query)
    {
        var term = query.Trim().Normalize();
        return rows.Where(row => row.Title.Normalize().Contains(term, StringComparison.OrdinalIgnoreCase)).ToArray();
    }

    public string Body(NoteSummary note) => Read(session.Load(note.Identity), obj =>
        obj.GetProperty("record_type").ValueEquals("document")
            ? obj.GetProperty("fields").GetProperty("notes").GetString()!
            : throw new InvalidOperationException("Expected a note."));

    public CredentialDetails OpenCredential(NoteSummary item, string password)
    {
        if (!item.IsCredential) throw new ArgumentException("Expected a credential.");
        SqlCipherDatabase.Verify(directory, vault, password);
        return Read(session.Load(item.Identity), obj =>
        {
            if (!obj.GetProperty("record_type").ValueEquals("credential"))
                throw new InvalidOperationException("Expected a credential.");
            var fields = obj.GetProperty("fields");
            return new CredentialDetails(fields.GetProperty("username").GetString()!,
                fields.GetProperty("password").GetString()!);
        });
    }

    private static T Read<T>(byte[] bytes, Func<JsonElement, T> select)
    {
        try
        {
            using var doc = JsonDocument.Parse(bytes);
            var obj = doc.RootElement;
            var fields = obj.GetProperty("fields");
            var supported = obj.GetProperty("record_type").GetString() switch
            {
                "document" => fields.GetPropertyCount() == 2 &&
                    fields.GetProperty("category").ValueEquals("Note") && fields.TryGetProperty("notes", out _),
                "credential" => fields.GetPropertyCount() == 3 && fields.TryGetProperty("username", out _) &&
                    fields.TryGetProperty("password", out _) &&
                    fields.GetProperty("service").ValueEquals(obj.GetProperty("title").GetString()),
                "identity" => fields.GetProperty("document_type").ValueEquals(obj.GetProperty("title").GetString()) &&
                    IdentityCard.FromFields(fields).ValidationError() == null,
                "payment_reference" => PaymentReference.Supports(fields, obj.GetProperty("title")),
                _ => false
            };
            if (!supported || obj.GetProperty("attachment_refs").GetArrayLength() != 0 ||
                obj.GetProperty("archived").GetBoolean() || obj.GetPropertyCount() != 6)
                throw new NotSupportedException("Unsupported record format.");
            return select(obj);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    // JCS keeps non-control Unicode literal, including supplementary characters.
    private static string Quote(string value)
    {
        var text = new StringBuilder("\"");
        foreach (char ch in value)
        {
            int i = "\"\\\b\t\n\f\r".IndexOf(ch);
            if (i >= 0) text.Append('\\').Append("\"\\btnfr"[i]);
            else if (ch < ' ') text.Append("\\u").Append(((int)ch).ToString("x4"));
            else text.Append(ch);
        }
        return text.Append('"').ToString();
    }

    public void Save(NoteSummary? current, string title, string body)
    {
        if (string.IsNullOrWhiteSpace(title) || string.IsNullOrWhiteSpace(body) ||
            title.EnumerateRunes().Count() > 128 || body.EnumerateRunes().Count() > 8192)
            throw new ArgumentException("Use a title and a note within the length limits.");
        var bytes = new UTF8Encoding(false, true).GetBytes(
            "{\"archived\":false,\"attachment_refs\":[],\"fields\":{\"category\":\"Note\",\"notes\":" +
            Quote(body) + "},\"payload_schema\":1,\"record_type\":\"document\",\"title\":" + Quote(title) + "}");
        Store(current, bytes, VaultItemKind.Note);
    }

    public void SaveCredential(NoteSummary? current, string service, string username, string password)
    {
        if (string.IsNullOrWhiteSpace(service) || string.IsNullOrWhiteSpace(username) ||
            string.IsNullOrEmpty(password) || service.EnumerateRunes().Count() > 128 ||
            username.EnumerateRunes().Count() > 320 || password.EnumerateRunes().Count() > 4096)
            throw new ArgumentException("Invalid credential fields.");
        var bytes = new UTF8Encoding(false, true).GetBytes(
            "{\"archived\":false,\"attachment_refs\":[],\"fields\":{\"password\":" + Quote(password) +
            ",\"service\":" + Quote(service) + ",\"username\":" + Quote(username) +
            "},\"payload_schema\":1,\"record_type\":\"credential\",\"title\":" + Quote(service) + "}");
        Store(current, bytes, VaultItemKind.Login);
    }

    private void Store(NoteSummary? current, byte[] bytes, VaultItemKind kind)
    {
        try
        {
            if (current == null) session.Add(bytes);
            else
            {
                if (Read(session.Load(current.Identity), Kind) != kind)
                    throw new InvalidOperationException("Record type cannot change.");
                session.Edit(current.Identity, bytes);
            }
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public void Delete(NoteSummary note) => session.Delete(note.Identity);
    public void Dispose() => session.Dispose();
}
