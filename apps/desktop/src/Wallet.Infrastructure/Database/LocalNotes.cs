using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Wallet.Security.Cryptography;

namespace Wallet.Infrastructure.Database;

public sealed record NoteSummary(RecordIdentity Identity, string Title);

// A dedicated test vault for document records created by the Windows notes editor.
[SupportedOSPlatform("windows")]
public sealed class LocalNotes : IDisposable
{
    private readonly VaultSession session;
    private LocalNotes(VaultSession session) => this.session = session;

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
        return new LocalNotes(SqlCipherDatabase.Unlock(folder, id, password));
    }

    public NoteSummary[] List() => session.List((id, bytes) =>
        new NoteSummary(id, Read(bytes, obj => obj.GetProperty("title").GetString()!))).ToArray();

    public static NoteSummary[] FilterTitles(NoteSummary[] rows, string query)
    {
        var term = query.Trim().Normalize();
        return rows.Where(row => row.Title.Normalize().Contains(term, StringComparison.OrdinalIgnoreCase)).ToArray();
    }

    public string Body(NoteSummary note) => Read(session.Load(note.Identity), obj =>
        obj.GetProperty("fields").GetProperty("notes").GetString()!);

    private static T Read<T>(byte[] bytes, Func<JsonElement, T> select)
    {
        try
        {
            using var doc = JsonDocument.Parse(bytes);
            var obj = doc.RootElement;
            if (!obj.GetProperty("record_type").ValueEquals("document") ||
                !obj.GetProperty("fields").GetProperty("category").ValueEquals("Note") ||
                !obj.GetProperty("fields").TryGetProperty("notes", out _) ||
                obj.GetProperty("attachment_refs").GetArrayLength() != 0 ||
                obj.GetProperty("archived").GetBoolean() || obj.GetPropertyCount() != 6)
                throw new NotSupportedException("Unsupported note format.");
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
        try
        {
            if (current == null) session.Add(bytes);
            else session.Edit(current.Identity, bytes);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public void Delete(NoteSummary note) => session.Delete(note.Identity);
    public void Dispose() => session.Dispose();
}
