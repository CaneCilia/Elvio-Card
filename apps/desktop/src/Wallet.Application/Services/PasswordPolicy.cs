using System.Text;
using System.Text.Json;

namespace Wallet.Application.Services;

public sealed record PasswordCheck(string Status, string Message, int Length)
{
    public bool Accepted => Status == "match";
}

public static class PasswordPolicy
{
    private sealed record Policy(int Minimum, int MaximumBytes, string[] Blocked,
        Dictionary<string, string> Messages);

    private static readonly Policy Rules = Load();
    private static readonly UTF8Encoding Strict = new(false, true);

    private static Policy Load()
    {
        using var data = typeof(PasswordPolicy).Assembly.GetManifestResourceStream("Wallet.PasswordPolicy.json")
            ?? throw new InvalidOperationException("Missing password policy.");
        return JsonSerializer.Deserialize<Policy>(data, JsonSerializerOptions.Web)
            ?? throw new InvalidOperationException("Invalid password policy.");
    }

    public static PasswordCheck Check(string password, string confirmation)
    {
        PasswordCheck Result(string status, int count = 0) => new(status, Rules.Messages[status], count);
        try
        {
            var normalized = password.Normalize(NormalizationForm.FormC);
            var repeated = confirmation.Normalize(NormalizationForm.FormC);
            if (Strict.GetByteCount(normalized) > Rules.MaximumBytes ||
                Strict.GetByteCount(repeated) > Rules.MaximumBytes) return Result("long");
            var runes = normalized.EnumerateRunes().ToArray();
            int count = runes.Length;
            if (count < Rules.Minimum) return Result("short", count);
            if (runes.All(r => r == runes[0]) || string.IsNullOrWhiteSpace(normalized) ||
                Rules.Blocked.Contains(normalized, StringComparer.OrdinalIgnoreCase))
                return Result("common", count);
            if (repeated.Length == 0) return Result("confirm", count);
            return Result(normalized == repeated ? "match" : "mismatch", count);
        }
        catch (ArgumentException)
        {
            return Result("invalid");
        }
    }
}
