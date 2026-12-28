using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Wallet.Security;

// Best effort for typed text. This cannot classify unlabeled short codes or images.
public static class PaymentContent
{
    private static readonly Regex Label = new(
        @"\b(?:cvv2?|cvc2?|cid|pin|otp|security\s*code|one[-\s]*time\s*(?:password|code)|card\s*(?:number|no)|pan)\s*(?:is\s*)?[:=#.-]?\s*\d",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public static bool IsProhibited(string text)
    {
        if (Label.IsMatch(text)) return true;
        Span<int> digits = stackalloc int[19];
        int count = 0;
        foreach (var rune in text.EnumerateRunes())
        {
            if (Rune.IsDigit(rune))
            {
                if (count == digits.Length) return true;
                digits[count++] = (int)Rune.GetNumericValue(rune);
            }
            else if (!Rune.IsWhiteSpace(rune) && rune.Value != '.' &&
                Rune.GetUnicodeCategory(rune) is not (UnicodeCategory.DashPunctuation or UnicodeCategory.Format))
            {
                if (PlausibleNumber(digits[..count])) return true;
                count = 0;
            }
        }
        return PlausibleNumber(digits[..count]);
    }

    private static bool PlausibleNumber(ReadOnlySpan<int> digits)
    {
        if (digits.Length < 13) return false;
        int sum = 0;
        for (int i = 0; i < digits.Length; i++)
        {
            int digit = digits[digits.Length - i - 1];
            if (i % 2 == 1) digit *= 2;
            sum += digit > 9 ? digit - 9 : digit;
        }
        return sum % 10 == 0;
    }
}
