using System.Security.Cryptography;
using System.Text.Json;
using Wallet.Security.Cryptography;

static byte[] Bytes(JsonElement obj, string field)
{
    var s = obj.GetProperty(field).GetString()!.Replace('-', '+').Replace('_', '/');
    return Convert.FromBase64String(s.PadRight((s.Length + 3) / 4 * 4, '='));
}

static void Check(JsonElement vector)
{
    var hkdf = vector.GetProperty("hkdf");
    var env = vector.GetProperty("envelope");
    var salt = env.GetProperty("vault_id").GetGuid().ToByteArray(bigEndian: true);
    var key = HkdfKeyDerivation.Derive(Bytes(hkdf, "ikm"), salt, Bytes(hkdf, "info"));
    if (!key.SequenceEqual(Bytes(hkdf, "okm"))) throw new Exception("Key mismatch");
    var tag = Bytes(env, "tag");
    byte[] Open() => AesGcmEncryption.Open(key, Bytes(env, "nonce"), Bytes(vector, "aad"),
        Bytes(env, "ciphertext"), tag);
    if (!Open().SequenceEqual(Bytes(vector, "plaintext"))) throw new Exception("Plaintext mismatch");
    tag[0] ^= 1;
    try { Open(); throw new Exception("Accepted a modified tag"); }
    catch (AuthenticationTagMismatchException) { }
}

foreach (var name in new[] { "record-encryption", "password-wrapper", "recovery-wrapper", "attachment-encryption" })
{
    using var doc = JsonDocument.Parse(File.ReadAllBytes(
        Path.Combine(AppContext.BaseDirectory, "vectors", name + ".json")));
    var root = doc.RootElement;
    if (root.TryGetProperty("chunks", out var chunks))
    {
        foreach (var chunk in chunks.EnumerateArray()) Check(chunk);
        Check(root.GetProperty("manifest"));
    }
    else Check(root);
    Console.WriteLine($"PASS {name}");
}

var preview = new Wallet.Application.Services.WalletPreview();
if (preview.Filter("Tickets", "").Length != 2 ||
    preview.Filter("All", "  mysURU ").Single().Category != "Tickets" ||
    preview.Filter("Identity", "Visa").Length != 0 ||
    preview.Filter("Payments", "0426").Single().Title != "Everyday card")
    throw new Exception("Preview filtering failed");
Console.WriteLine("PASS sample wallet filtering");

var guide = new Wallet.Application.Services.OnboardingGuide();
foreach (var path in guide.Paths)
{
    guide.Start(path);
    if (!guide.HasNext || guide.Current != path.Steps[0]) throw new Exception("Invalid start");
    guide.Next();
    if (guide.HasNext || guide.Current != path.Steps[1]) throw new Exception("Invalid next");
    guide.Back();
    guide.Back();
    if (guide.Current != null) throw new Exception("Back did not exit");
    guide.Start(path);
    guide.Next();
    guide.Next();
    if (guide.Current != null || guide.Index != 0) throw new Exception("Guide did not reset");
}
Console.WriteLine("PASS onboarding navigation");
