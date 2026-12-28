using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Wallet.Security.Cryptography;

internal static class RecordPayload
{
    private static readonly Dictionary<string, JsonElement> Schemas = new[] {
        "credential", "payment_reference", "ticket", "identity", "document"
    }.ToDictionary(type => type, type =>
    {
        using var stream = typeof(RecordPayload).Assembly.GetManifestResourceStream(
            "Wallet.Schema." + type.Replace('_', '-') + ".schema.json")!;
        using var doc = JsonDocument.Parse(stream);
        return doc.RootElement.Clone();
    });

    private static void Require(bool ok)
    {
        if (!ok) throw new InvalidDataException("Invalid WLT1 record payload.");
    }

    public static void Validate(byte[] bytes, bool forWrite = false)
    {
        try
        {
            using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions {
                AllowDuplicateProperties = false, MaxDepth = 8
            });
            var obj = doc.RootElement;
            Require(obj.ValueKind == JsonValueKind.Object);
            if (obj.TryGetProperty("payload_schema", out var version) &&
                version.ValueKind == JsonValueKind.Number && version.TryGetInt64(out var n) &&
                n is > 1 and <= 9007199254740991)
                throw new NotSupportedException("Keep the original encrypted revision for a newer client.");
            Require(obj.TryGetProperty("record_type", out var type) && type.ValueKind == JsonValueKind.String);
            Require(Schemas.TryGetValue(type.GetString()!, out var schema));
            Check(obj, schema);
            Canonical(bytes);
            // Keep older records readable for removal or correction.
            if (forWrite && type.GetString() is "document" or "payment_reference" or "credential" or "identity")
            {
                Require(!PaymentContent.IsProhibited(obj.GetProperty("title").GetString()!));
                foreach (var field in obj.GetProperty("fields").EnumerateObject())
                    if (field.Value.ValueKind == JsonValueKind.String)
                        Require(!PaymentContent.IsProhibited(field.Value.GetString()!));
            }
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException)
        {
            throw new InvalidDataException("Invalid WLT1 record payload.");
        }
    }

    // The five bundled V1 schemas only use objects, arrays, strings, booleans and bounded integers.
    private static void Check(JsonElement value, JsonElement rule)
    {
        if (rule.TryGetProperty("const", out var constant))
        {
            Require(JsonElement.DeepEquals(value, constant));
            return;
        }
        if (rule.TryGetProperty("enum", out var choices))
        {
            Require(choices.EnumerateArray().Any(c => JsonElement.DeepEquals(value, c)));
            return;
        }
        int Limit(string name) => rule.GetProperty(name).GetInt32();
        switch (rule.GetProperty("type").GetString())
        {
            case "object":
                var properties = rule.GetProperty("properties");
                foreach (var required in rule.GetProperty("required").EnumerateArray())
                    Require(value.TryGetProperty(required.GetString()!, out _));
                foreach (var field in value.EnumerateObject())
                {
                    Require(properties.TryGetProperty(field.Name, out var child));
                    Check(field.Value, child);
                }
                break;
            case "array":
                int count = value.GetArrayLength();
                Require(count >= Limit("minItems") && count <= Limit("maxItems"));
                var seen = new HashSet<string>(StringComparer.Ordinal);
                foreach (var item in value.EnumerateArray())
                {
                    Check(item, rule.GetProperty("items"));
                    Require(seen.Add(item.GetRawText()));
                }
                break;
            case "boolean":
                Require(value.ValueKind is JsonValueKind.True or JsonValueKind.False);
                break;
            case "integer":
                int number = value.GetInt32();
                Require(number >= Limit("minimum") && number <= Limit("maximum"));
                break;
            case "string":
                string s = value.GetString() ?? throw new InvalidDataException();
                int length = s.EnumerateRunes().Count();
                Require(length >= Limit("minLength") && length <= Limit("maxLength"));
                if (rule.TryGetProperty("pattern", out var pattern))
                    Require(Regex.IsMatch(s, pattern.GetString()!, RegexOptions.NonBacktracking));
                if (rule.TryGetProperty("format", out var format))
                    Require(format.GetString() switch {
                        "date" => DateOnly.TryParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture,
                            DateTimeStyles.None, out _),
                        "date-time" => Regex.IsMatch(s, @"^\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d(\.\d+)?([Zz]|[+-]\d\d:\d\d)\z")
                            && DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out _),
                        "uri" => Uri.IsWellFormedUriString(s, UriKind.Absolute),
                        _ => false
                    });
                break;
            default: throw new InvalidDataException();
        }
    }

    // Verify the JCS subset directly to avoid platform-specific JSON escaping.
    private static void Canonical(ReadOnlySpan<byte> bytes)
    {
        var reader = new Utf8JsonReader(bytes);
        var names = new string?[8];
        long end = 0;
        while (reader.Read())
        {
            long gap = reader.TokenStartIndex - end;
            Require(gap == 0 || (gap == 1 && bytes[(int)end] == ','));
            end = reader.BytesConsumed;
            if (reader.TokenType == JsonTokenType.StartObject) names[reader.CurrentDepth] = null;
            if (reader.TokenType == JsonTokenType.PropertyName)
            {
                string name = reader.GetString()!;
                int i = reader.CurrentDepth - 1;
                Require(!reader.ValueIsEscaped && string.CompareOrdinal(names[i], name) < 0);
                Require(end - reader.TokenStartIndex == reader.ValueSpan.Length + 3);
                names[i] = name;
            }
            if (reader.TokenType == JsonTokenType.Number)
                Require(reader.TryGetInt64(out var n) && n >= 1);
            if (reader.TokenType != JsonTokenType.String || !reader.ValueIsEscaped) continue;
            var raw = reader.ValueSpan;
            for (int i = 0; i < raw.Length; i++)
            {
                if (raw[i] != '\\') continue;
                byte escape = raw[++i];
                if (escape != 'u') { Require(escape != '/'); continue; }
                var hex = raw.Slice(i + 1, 4);
                Require(hex[0] == '0' && hex[1] == '0' && hex[2] is 48 or 49 &&
                    !(hex[3] is >= 65 and <= 70) &&
                    !(hex[2] == '0' && "89acd"u8.Contains(hex[3])));
                i += 4;
            }
        }
        Require(end == bytes.Length);
    }
}
