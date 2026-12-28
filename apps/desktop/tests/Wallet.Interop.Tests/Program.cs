using Wallet.Application.Services;
using System.Security.Cryptography;
using System.Text.Json;
using Wallet.Security.Cryptography;

if (OperatingSystem.IsWindows() && args is ["--interrupt-test-write"])
{
    WindowsStorageTests.HoldWrite();
    return;
}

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

static void Expect(string sample, string repeat, string expected)
{
    if (PasswordPolicy.Check(sample, repeat).Status != expected)
        throw new Exception($"Password check failed for {expected}");
}
const string demo = "A sample phrase";
Expect(demo, demo, "match");
Expect(demo[..14], demo[..14], "short");
Expect(demo, demo.ToLowerInvariant(), "mismatch");
Expect(demo, demo + " ", "mismatch");
Expect(demo, "", "confirm");
Expect("PASSWORDPASSWORD", "PASSWORDPASSWORD", "common");
Expect(new string('a', 15), "", "common");
Expect(demo + "e\u0301", demo + "\u00e9", "match");
Expect(demo + "\ud800", "", "invalid");
Expect(demo, "\udfff", "invalid");
Expect(demo[..13] + "\U0001F512", "", "short");
var boundary = demo + "x" + string.Concat(Enumerable.Repeat("\U0001F512", 252));
Expect(boundary, boundary, "match");
Expect(boundary + "x", "", "long");
Console.WriteLine("PASS password policy");

using var argon = JsonDocument.Parse(File.ReadAllBytes(
    Path.Combine(AppContext.BaseDirectory, "vectors", "argon2id.json")));
using var wrapper = JsonDocument.Parse(File.ReadAllBytes(
    Path.Combine(AppContext.BaseDirectory, "vectors", "password-wrapper.json")));
var phrase = argon.RootElement.GetProperty("passphrase").GetString()!;
var envelope = wrapper.RootElement.GetProperty("envelope");
var profile = envelope.GetProperty("kdf");
var expected = Bytes(wrapper.RootElement.GetProperty("hkdf"), "okm");
byte[] Derive(string sample, JsonElement kdf, long epoch = 1) =>
    PasswordWrappingKey.Derive(sample, kdf, envelope.GetProperty("vault_id").GetGuid(),
        epoch, envelope.GetProperty("wrapper_id").GetGuid());

if (!Derive(phrase, profile).SequenceEqual(expected) ||
    !Derive(phrase.Normalize(), profile).SequenceEqual(expected) ||
    Derive(phrase.Trim(), profile).SequenceEqual(expected) ||
    Derive(phrase, profile, 2).SequenceEqual(expected) ||
    Derive(phrase, PasswordWrappingKey.NewProfile()).SequenceEqual(expected))
    throw new Exception("Password wrapping key mismatch");

void Reject(string sample, JsonElement kdf, long epoch = 1)
{
    try { Derive(sample, kdf, epoch); }
    catch (ArgumentException) { return; }
    throw new Exception("Accepted invalid password derivation input");
}
Reject("\ud800", profile);
Reject(new string('é', 513), profile);
Reject(phrase, profile, 0);
var raw = profile.GetRawText();
foreach (var invalid in new[] {
    raw.Replace("65536", "1"), raw.Replace("argon2id", "argon2i"),
    raw.Replace("19", "16"), raw.Replace("ICEi", "IC="),
    raw.Insert(1, "\"lanes\":4,"), raw.Insert(1, "\"extra\":0,"), "{}"
})
{
    using var bad = JsonDocument.Parse(invalid);
    Reject(phrase, bad.RootElement);
}
Console.WriteLine("PASS WLT1 password wrapping key and profile validation");

var fixture = new PasswordWrapper(envelope.GetProperty("vault_id").GetGuid(),
    envelope.GetProperty("epoch").GetInt64(), envelope.GetProperty("wrapper_id").GetGuid(),
    Bytes(profile, "salt"), Bytes(envelope, "nonce"), Bytes(envelope, "ciphertext"), Bytes(envelope, "tag"));
if (!fixture.Unwrap(phrase).SequenceEqual(Bytes(wrapper.RootElement, "plaintext")))
    throw new Exception("Wrong fixture root");
var secret = PasswordWrapper.NewRoot();
var first = PasswordWrapper.Wrap(secret, phrase, fixture.Vault, 1);
var second = PasswordWrapper.Wrap(secret, phrase, fixture.Vault, 1);
if (first.Wrapper == second.Wrapper || first.Salt.SequenceEqual(second.Salt) ||
    first.Nonce.SequenceEqual(second.Nonce) || secret.SequenceEqual(PasswordWrapper.NewRoot()) ||
    !first.Unwrap(phrase).SequenceEqual(secret) || !second.Unwrap(phrase).SequenceEqual(secret))
    throw new Exception("Root wrapping or freshness failed");
CryptographicOperations.ZeroMemory(secret);
void RejectWrapper(PasswordWrapper value, string password)
{
    try { value.Unwrap(password); }
    catch (AuthenticationTagMismatchException) { return; }
    throw new Exception("Unauthenticated root accepted");
}
RejectWrapper(first, phrase + "x");
RejectWrapper(first with { Epoch = 2 }, phrase);
RejectWrapper(first with { Nonce = second.Nonce }, phrase);
RejectWrapper(first with { Ciphertext = second.Ciphertext }, phrase);
RejectWrapper(first with { Tag = second.Tag }, phrase);
Console.WriteLine("PASS WLT1 password root wrapping, freshness and authentication");

using var recordDoc = JsonDocument.Parse(File.ReadAllBytes(
    Path.Combine(AppContext.BaseDirectory, "vectors", "record-encryption.json")));
var vector = recordDoc.RootElement;
var header = vector.GetProperty("envelope");
var recordRoot = Bytes(vector.GetProperty("hkdf"), "ikm");
var payload = Bytes(vector, "plaintext");
var sampleRecord = new RecordEnvelope(header.GetProperty("vault_id").GetGuid(),
    header.GetProperty("epoch").GetInt64(), header.GetProperty("object_id").GetGuid(),
    header.GetProperty("revision_id").GetGuid(), [], Bytes(header, "nonce"),
    Bytes(header, "ciphertext"), Bytes(header, "tag"));
if (!sampleRecord.Open(recordRoot).SequenceEqual(payload)) throw new Exception("Record fixture failed");
RecordEnvelope Edit() => RecordEnvelope.Seal(recordRoot, sampleRecord.Vault, 1, sampleRecord.ObjectId,
    [sampleRecord.Revision], payload);
var edit = Edit();
var retry = Edit();
if (edit.Revision == retry.Revision || edit.Nonce.SequenceEqual(retry.Nonce) ||
    !edit.Open(recordRoot).SequenceEqual(payload)) throw new Exception("Record edit failed");
void RejectRecord(RecordEnvelope value, byte[] key)
{
    try { value.Open(key); }
    catch (AuthenticationTagMismatchException) { return; }
    throw new Exception("Unauthenticated record accepted");
}
RejectRecord(edit, new byte[32]);
RejectRecord(edit with { Parents = [] }, recordRoot);
RejectRecord(edit with { ObjectId = Guid.NewGuid() }, recordRoot);
RejectRecord(edit with { Ciphertext = retry.Ciphertext }, recordRoot);
RejectRecord(edit with { Tag = retry.Tag }, recordRoot);
try { (edit with { Parents = [fixture.Vault, fixture.Vault] }).Open(recordRoot);
    throw new Exception("Duplicate parents accepted"); }
catch (ArgumentException) { }
Console.WriteLine("PASS WLT1 record fixture, edits and authentication");

var identity = new RecordIdentity(sampleRecord.Vault, sampleRecord.Epoch, sampleRecord.ObjectId, sampleRecord.Revision);
var wire = RecordCodec.Encode(sampleRecord);
if (!RecordCodec.Open(wire, identity, recordRoot).SequenceEqual(payload) ||
    !SHA256.HashData(wire).SequenceEqual(Bytes(vector, "digest")))
    throw new Exception("Record serialization mismatch");
static void Invalid(Action check)
{
    try { check(); }
    catch (InvalidDataException) { return; }
    throw new Exception("Accepted invalid record data");
}
foreach (var wrong in new[] { identity with { Vault = Guid.NewGuid() }, identity with { Epoch = 2 },
    identity with { ObjectId = Guid.NewGuid() }, identity with { Revision = Guid.NewGuid() } })
    Invalid(() => RecordCodec.Open(wire, wrong, recordRoot));
var utf8 = System.Text.Encoding.UTF8;
var json = utf8.GetString(wire);
foreach (var bad in new[] { json + " ", json.Insert(1, "\"v\":1,"), json.Insert(1, "\"other\":0,"),
    json.Replace("\"v\":1", "\"v\":2"), json.Replace("\"epoch\":1", "\"epoch\":1.0"),
    json.Replace("record", "manifest"), json.Replace("null", "0"),
    json.Replace("BAQEBAQEBAQEBAQE", "BAQEBAQEBAQEBAQE="),
    json.Replace(identity.Vault.ToString(), identity.Vault.ToString().ToUpperInvariant()),
    json.Replace("SHA256", "SHA512"), json.Replace("L6Cs", "L6+s") })
    Invalid(() => RecordCodec.Open(utf8.GetBytes(bad), identity, recordRoot));
var original = utf8.GetString(payload);
void SealText(string text) => RecordEnvelope.Seal(recordRoot, identity.Vault, 1,
    identity.ObjectId, [], utf8.GetBytes(text));
foreach (var bad in new[] { original + "\n", original.Insert(1, "\"archived\":false,"),
    original.Replace("café", @"caf\u00e9"), original.Replace("Demo", @"Demo\/"),
    original.Replace("false,", "false, "), original.Replace("false", "0"),
    original.Replace("\"notes\"", "\"pin\""), original.Replace("schema\":1", "schema\":1e0"),
    original.Replace("\"archived\":false,\"attachment_refs\":[]", "\"attachment_refs\":[],\"archived\":false") })
    Invalid(() => SealText(bad));
try { SealText(original.Replace("schema\":1", "schema\":2")); throw new Exception("Accepted V2"); }
catch (NotSupportedException) { }
foreach (var (kind, fields) in new[] {
    ("payment_reference", """{"expiry_month":12,"expiry_year":2030,"issuer":"Demo","last4":"0123"}"""),
    ("document", """{"category":"Demo"}"""),
    ("identity", """{"document_type":"ID","holder":"Demo","issuer":"Demo"}"""),
    ("ticket", """{"category":"flight","event_start":"2030-01-01T12:00:00Z","issuer":"Demo"}""") })
    SealText($$"""{"archived":false,"attachment_refs":[],"fields":{{fields}},"payload_schema":1,"record_type":"{{kind}}","title":"🔒"}""");
Console.WriteLine("PASS canonical record codec, identity binding and V1 payload schemas");

const string payment = """{"archived":false,"attachment_refs":[],"fields":{"expiry_month":12,"expiry_year":2030,"issuer":"Demo","last4":"0123"},"payload_schema":1,"record_type":"payment_reference","title":"Everyday"}""";
SealText(payment);
foreach (var value in new[] { "123", "12345", "１２３４", "4111111111111111" })
    Invalid(() => SealText(payment.Replace("0123", value)));
foreach (var field in new[] { "cvv", "cvc", "card_number", "pin", "otp", "unexpected" })
    Invalid(() => SealText(payment.Replace("\"expiry_month\"", $"\"{field}\":\"123\",\"expiry_month\"")));
Invalid(() => SealText(payment.Replace("[]",
    $$"""[{"attachment_id":"{{Guid.NewGuid()}}","revision_id":"{{Guid.NewGuid()}}"}]""")));
foreach (var value in new[] { "4111-1111-1111-1111", "４１１１ １１１１ １１１１ １１１１",
    "CVV: 123", "ATM PIN 1234", "OTP is 123456", "CVC2=123", "Card number: 1234567890123456" })
{
    Invalid(() => SealText(payment.Replace("Everyday", value)));
    Invalid(() => SealText(payment.Replace("Demo", value)));
}
Console.WriteLine("PASS payment reference allowlist, last four digits and prohibited content rejection");

var wrapped = PasswordWrapperCodec.Encode(fixture);
var digest = Bytes(vector, "digest");
byte[] Recover(byte[] candidate, Guid expectedId, string password) =>
    PasswordWrapperCodec.Recover(candidate, password, expectedId, identity, digest, wire);
if (!SHA256.HashData(wrapped).SequenceEqual(Bytes(wrapper.RootElement, "digest")) ||
    !Recover(wrapped, fixture.Wrapper, phrase).SequenceEqual(recordRoot))
    throw new Exception("Password wrapper fixture mismatch");
var fresh = PasswordWrapper.Wrap(recordRoot, phrase, identity.Vault, identity.Epoch);
if (!Recover(PasswordWrapperCodec.Encode(fresh), fresh.Wrapper, phrase).SequenceEqual(recordRoot))
    throw new Exception("New password wrapper failed");
var wrapperText = utf8.GetString(wrapped);
foreach (var bad in new[] { wrapperText + " ", wrapperText.Insert(1, "\"v\":1,"),
    wrapperText.Insert(1, "\"extra\":0,"), wrapperText.Replace("65536", "65537"),
    wrapperText.Replace("argon2id", "argon2i"), wrapperText.Replace("password", "recovery"),
    wrapperText.Replace("\"v\":1", "\"v\":2"), wrapperText.Replace("ICEi", "ICE=") })
    Invalid(() => Recover(utf8.GetBytes(bad), fixture.Wrapper, phrase));
Invalid(() => Recover(wrapped, fresh.Wrapper, phrase));
Invalid(() => PasswordWrapperCodec.Recover(wrapped, phrase, fixture.Wrapper, identity, new byte[32], wire));
Invalid(() => PasswordWrapperCodec.Recover(wrapped, phrase, fixture.Wrapper, identity, digest, []));
Invalid(() => PasswordWrapperCodec.Recover(wrapped, phrase, fixture.Wrapper,
    identity with { Revision = Guid.NewGuid() }, digest, wire));
try { Recover(wrapped, fixture.Wrapper, phrase + "x"); throw new Exception("Wrong password accepted"); }
catch (AuthenticationTagMismatchException) { }
try { Recover(PasswordWrapperCodec.Encode(first), first.Wrapper, phrase);
    throw new Exception("Valid wrapper with unrelated root accepted"); }
catch (AuthenticationTagMismatchException) { }
Console.WriteLine("PASS canonical password wrapper and trusted record verification");

var localCheck = PasswordWrapperCodec.LocalCheckpoint(recordRoot, identity.Vault, 1, fixture.Wrapper);
void VerifyEmpty(byte[] check) => PasswordWrapperCodec.VerifyLocal(wrapped, phrase,
    identity.Vault, 1, fixture.Wrapper, check);
VerifyEmpty(localCheck);
Invalid(() => VerifyEmpty([]));
foreach (var bad in new[] {
    PasswordWrapperCodec.LocalCheckpoint(new byte[32], identity.Vault, 1, fixture.Wrapper),
    PasswordWrapperCodec.LocalCheckpoint(recordRoot, identity.Vault, 2, fixture.Wrapper),
    PasswordWrapperCodec.LocalCheckpoint(recordRoot, identity.Vault, 1, fresh.Wrapper) })
{
    try { VerifyEmpty(bad); throw new Exception("Unrelated local checkpoint accepted"); }
    catch (CryptographicException) { }
}
Console.WriteLine("PASS empty vault root confirmation without a user record");

var deletion = RecordEnvelope.SealDeletion(recordRoot, identity);
var deletedId = identity with { Revision = deletion.Revision };
var deletedWire = RecordCodec.Encode(deletion);
if (RecordCodec.OpenRevision(deletedWire, deletedId, recordRoot) != null ||
    deletion.Parents.Single() != identity.Revision) throw new Exception("Invalid deletion");
Invalid(() => RecordCodec.Open(deletedWire, deletedId, recordRoot));
try
{
    RecordCodec.OpenRevision(RecordCodec.Encode(deletion with { Parents = [edit.Revision] }), deletedId, recordRoot);
    throw new Exception("Changed deletion parent accepted");
}
catch (AuthenticationTagMismatchException) { }
Console.WriteLine("PASS authenticated tombstone and rejection of changed parent");

RecoveryTests.Run();
if (OperatingSystem.IsWindows()) WindowsStorageTests.Run(phrase, utf8);
