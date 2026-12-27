using System.Globalization;
using System.Text;
using System.Text.Json;
using Wallet.Security;

namespace Wallet.Infrastructure.Database;

public sealed class PaymentReference(string issuer, string last4, int expiryMonth, int expiryYear,
    string nickname = "")
{
    public string Issuer { get; } = issuer;
    public string Nickname { get; } = nickname;
    public string Title => Nickname.Length == 0 ? Issuer : Nickname;
    public string Last4 { get; } = last4;
    public int ExpiryMonth { get; } = expiryMonth;
    public int ExpiryYear { get; } = expiryYear;

    public string? ValidationError()
    {
        if (string.IsNullOrWhiteSpace(Issuer) || (Nickname.Length != 0 && string.IsNullOrWhiteSpace(Nickname)))
            return "Enter an issuer and either fill in the nickname or leave it empty.";
        foreach (var label in new[] { Issuer, Nickname })
            if (label.EnumerateRunes().Count() > 128 || label.Any(char.IsControl) ||
                label.EnumerateRunes().Any(Rune.IsNumber) || PaymentContent.IsProhibited(label))
                return "Use up to 128 characters without numbers in the issuer and nickname.";
        if (Last4.Length != 4 || !Last4.All(char.IsAsciiDigit))
            return "Enter only the last four digits, using 0 to 9.";
        if (ExpiryMonth is < 1 or > 12 || ExpiryYear is < 2000 or > 2199)
            return "Use a month from 01 to 12 and a year from 2000 to 2199.";
        return null;
    }

    internal static PaymentReference FromFields(JsonElement fields) => new(
        fields.GetProperty("issuer").GetString()!, fields.GetProperty("last4").GetString()!,
        fields.GetProperty("expiry_month").GetInt32(), fields.GetProperty("expiry_year").GetInt32(),
        fields.TryGetProperty("nickname", out var name) ? name.GetString()! : "");

    // Never silently discard other V1 fields when editing an unsupported reference.
    internal static bool Supports(JsonElement fields, JsonElement title)
    {
        if (fields.GetPropertyCount() != (fields.TryGetProperty("nickname", out _) ? 5 : 4)) return false;
        var card = FromFields(fields);
        return title.ValueEquals(card.Title) && card.ValidationError() == null;
    }
}

public sealed partial class LocalNotes
{
    public PaymentReference OpenPayment(NoteSummary item, string password)
    {
        if (item.Kind != VaultItemKind.Payment) throw new ArgumentException("Expected a payment reference.");
        SqlCipherDatabase.Verify(directory, vault, password);
        return Read(session.Load(item.Identity), obj => Kind(obj) == VaultItemKind.Payment
            ? PaymentReference.FromFields(obj.GetProperty("fields"))
            : throw new InvalidOperationException("Expected a payment reference."));
    }

    public void SavePayment(NoteSummary? current, PaymentReference card)
    {
        if (card.ValidationError() is { } error) throw new ArgumentException(error);
        var nickname = card.Nickname.Length == 0 ? "" : ",\"nickname\":" + Quote(card.Nickname);
        var bytes = new UTF8Encoding(false, true).GetBytes(
            "{\"archived\":false,\"attachment_refs\":[],\"fields\":{\"expiry_month\":" +
            card.ExpiryMonth.ToString(CultureInfo.InvariantCulture) + ",\"expiry_year\":" +
            card.ExpiryYear.ToString(CultureInfo.InvariantCulture) + ",\"issuer\":" + Quote(card.Issuer) +
            ",\"last4\":" + Quote(card.Last4) + nickname +
            "},\"payload_schema\":1,\"record_type\":\"payment_reference\",\"title\":" + Quote(card.Title) + "}");
        Store(current, bytes, VaultItemKind.Payment);
    }
}
