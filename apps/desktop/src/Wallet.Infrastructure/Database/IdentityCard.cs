using System.Globalization;
using System.Text;
using System.Text.Json;
using Wallet.Security;

namespace Wallet.Infrastructure.Database;

public sealed class IdentityCard(string documentType, string holder, string issuer,
    string last4 = "", string issuedOn = "", string expiresOn = "")
{
    public string DocumentType { get; } = documentType;
    public string Holder { get; } = holder;
    public string Issuer { get; } = issuer;
    public string Last4 { get; } = last4;
    public string IssuedOn { get; } = issuedOn;
    public string ExpiresOn { get; } = expiresOn;

    internal static IdentityCard FromFields(JsonElement fields)
    {
        string Value(string name) => fields.TryGetProperty(name, out var value) ? value.GetString()! : "";
        return new(Value("document_type"), Value("holder"), Value("issuer"), Value("identifier_last4"),
            Value("issued_on"), Value("expires_on"));
    }

    public string? ValidationError()
    {
        foreach (var value in new[] { DocumentType, Holder, Issuer })
        {
            if (string.IsNullOrWhiteSpace(value) || value.EnumerateRunes().Count() > 128 ||
                value.Any(char.IsControl))
                return "Enter a document type, holder and issuer of up to 128 characters each.";
            if (value.EnumerateRunes().Count(Rune.IsDigit) > 4 || PaymentContent.IsProhibited(value))
                return "Remove identification numbers and payment details from the text fields.";
        }
        if (Last4.Length != 0 && (Last4.Length != 4 || !Last4.All(char.IsAsciiDigit)))
            return "Enter exactly four digits from 0 to 9, or leave the identifier blank.";
        static bool Date(string text) => DateOnly.TryParseExact(text, "yyyy-MM-dd",
            CultureInfo.InvariantCulture, DateTimeStyles.None, out _);
        if ((IssuedOn.Length > 0 && !Date(IssuedOn)) || (ExpiresOn.Length > 0 && !Date(ExpiresOn)))
            return "Use valid dates in YYYY-MM-DD format or leave them blank.";
        if (IssuedOn.Length > 0 && ExpiresOn.Length > 0 && string.CompareOrdinal(IssuedOn, ExpiresOn) > 0)
            return "The expiry date cannot be earlier than the issue date.";
        return null;
    }
}

public sealed partial class LocalNotes
{
    public IdentityCard OpenIdentity(NoteSummary item, string password)
    {
        if (item.Kind != VaultItemKind.Identity) throw new ArgumentException("Expected an identity card.");
        SqlCipherDatabase.Verify(directory, vault, password);
        return Read(session.Load(item.Identity), obj => Kind(obj) == VaultItemKind.Identity
            ? IdentityCard.FromFields(obj.GetProperty("fields"))
            : throw new InvalidOperationException("Expected an identity card."));
    }

    public void SaveIdentity(NoteSummary? current, IdentityCard card)
    {
        if (card.ValidationError() is { } error) throw new ArgumentException(error);
        static string Optional(string key, string value) => value.Length == 0 ? "" : "," + Quote(key) + ":" + Quote(value);
        var bytes = new UTF8Encoding(false, true).GetBytes(
            "{\"archived\":false,\"attachment_refs\":[],\"fields\":{\"document_type\":" + Quote(card.DocumentType) +
            Optional("expires_on", card.ExpiresOn) + ",\"holder\":" + Quote(card.Holder) +
            Optional("identifier_last4", card.Last4) + Optional("issued_on", card.IssuedOn) +
            ",\"issuer\":" + Quote(card.Issuer) + "},\"payload_schema\":1,\"record_type\":\"identity\",\"title\":" +
            Quote(card.DocumentType) + "}");
        Store(current, bytes, VaultItemKind.Identity);
    }
}
