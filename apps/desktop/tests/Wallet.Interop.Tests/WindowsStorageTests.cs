using System.Security.Cryptography;
using System.Diagnostics;
using Microsoft.Data.Sqlite;
using Wallet.Infrastructure.Database;
using Wallet.Security.Cryptography;

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
static class WindowsStorageTests
{
    public static void Run(string phrase, System.Text.Encoding utf8)
    {
        var temp = Directory.CreateTempSubdirectory("wallet-storage-test-");
        var folder = Path.Combine(temp.FullName, "empty");
        var dbPath = Path.Combine(folder, "vault.db");
        var anchorPath = Path.Combine(folder, "local.dpapi");
        static void Fails<T>(Action attempt) where T : Exception
        {
            try { attempt(); }
            catch (T) { return; }
            throw new Exception("Expected rejection: " + typeof(T).Name);
        }
        try
        {
            Fails<ArgumentException>(() => SqlCipherDatabase.Create(folder, phrase, "mismatch"));
            if (Directory.Exists(folder)) throw new Exception("Rejected enrollment created a vault");
            var id = SqlCipherDatabase.Create(folder, phrase, phrase);
            SqlCipherDatabase.Verify(folder, id, phrase.Normalize());
            Fails<IOException>(() => SqlCipherDatabase.Create(folder, phrase, phrase));
            Fails<InvalidDataException>(() => SqlCipherDatabase.Verify(folder, Guid.NewGuid(), phrase));
            Fails<AuthenticationTagMismatchException>(() => SqlCipherDatabase.Verify(folder, id, phrase + "x"));
            Fails<AuthenticationTagMismatchException>(() => SqlCipherDatabase.Unlock(folder, id, phrase + "x"));
            var markerText = "Offline synthetic marker 81624";
            var original = utf8.GetBytes("""{"archived":false,"attachment_refs":[],"fields":{"service":"Synthetic"},"payload_schema":1,"record_type":"credential","title":"Offline synthetic marker 81624"}""");
            var updated = utf8.GetBytes(utf8.GetString(original).Replace("81624", "92535"));
            using (var initial = SqlCipherDatabase.Unlock(folder, id, phrase))
                if (initial.List().Count != 0) throw new Exception("Expected an empty migrated database");
            var emptyDatabase = File.ReadAllBytes(dbPath);
            var emptyAnchor = File.ReadAllBytes(anchorPath);
            var session = SqlCipherDatabase.Unlock(folder, id, phrase);
            RecordIdentity remaining;
            using (session)
            {
                if (session.List().Count != 0) throw new Exception("New vault was not empty");
                var first = session.Add(original);
                remaining = session.Add(updated);
                if (session.List().Count != 2 || !session.Load(first).SequenceEqual(original))
                    throw new Exception("Create or read failed");
                Fails<InvalidDataException>(() => session.Edit(first, "{}"u8));
                Fails<ArgumentException>(() => session.Load(first with { Vault = Guid.NewGuid() }));
                using var other = SqlCipherDatabase.Unlock(folder, id, phrase);
                var current = other.Edit(first, updated);
                if (current.Revision == first.Revision || current.ObjectId != first.ObjectId ||
                    !session.Load(current).SequenceEqual(updated)) throw new Exception("Update failed");
                Fails<InvalidOperationException>(() => session.Edit(first, original));
                Fails<InvalidOperationException>(() => session.Delete(first));
                session.Delete(current);
                Fails<KeyNotFoundException>(() => other.Load(current));
                Fails<KeyNotFoundException>(() => other.Edit(current, original));
                if (other.List().Single() != remaining) throw new Exception("Deletion failed");
            }
            Fails<ObjectDisposedException>(() => session.List());
            Fails<ObjectDisposedException>(() => session.Load(remaining));
            Fails<ObjectDisposedException>(() => session.Add(original));
            var committed = File.ReadAllBytes(dbPath);
            var latestAnchor = File.ReadAllBytes(anchorPath);
            File.WriteAllBytes(dbPath, emptyDatabase);
            Fails<InvalidDataException>(() => SqlCipherDatabase.Verify(folder, id, phrase));
            File.WriteAllBytes(dbPath, committed);
            File.WriteAllBytes(anchorPath, emptyAnchor);
            Fails<InvalidDataException>(() => SqlCipherDatabase.Unlock(folder, id, phrase));
            File.WriteAllBytes(anchorPath, latestAnchor);
            Console.WriteLine("PASS rejection of database-only and checkpoint-only rollback");
            var pending = PendingAnchor(emptyAnchor, latestAnchor);
            foreach (var image in new[] { emptyDatabase, committed })
            {
                File.WriteAllBytes(dbPath, image);
                File.WriteAllBytes(anchorPath, pending);
                using (var recovered = SqlCipherDatabase.Unlock(folder, id, phrase))
                    if (recovered.List().Count != (image == committed ? 1 : 0))
                        throw new Exception("Incorrect pending checkpoint recovery");
                File.WriteAllBytes(dbPath, image == committed ? emptyDatabase : committed);
                Fails<InvalidDataException>(() => SqlCipherDatabase.Verify(folder, id, phrase));
            }
            File.WriteAllBytes(dbPath, committed);
            Console.WriteLine("PASS pending checkpoint recovery before and after database commit");
            InterruptWrite(folder, phrase, markerText, remaining.ObjectId);
            using (var reopened = SqlCipherDatabase.Unlock(folder, id, phrase))
            {
                if (reopened.List().Single() != remaining || !reopened.Load(remaining).SequenceEqual(updated))
                    throw new Exception("Records did not survive reopen");
                using var probe = OpenSyntheticDatabase(dbPath, anchorPath);
                using var cmd = probe.CreateCommand();
                cmd.CommandText = "SELECT count(*) FROM revisions";
                if (cmd.ExecuteScalar() is not 4L) throw new Exception("Revision history was not retained");
                if (File.Exists(dbPath + "-journal")) throw new Exception("Journal survived recovery");
                Console.WriteLine("PASS live journal marker scan and interrupted writer recovery");
                cmd.CommandText = """
                    CREATE TRIGGER simulate_failure AFTER INSERT ON revisions
                    BEGIN SELECT RAISE(FAIL, 'test write interruption'); END;
                    """;
                cmd.ExecuteNonQuery();
                Fails<SqliteException>(() => reopened.Edit(remaining, original));
                cmd.CommandText = "DROP TRIGGER simulate_failure";
                cmd.ExecuteNonQuery();
                cmd.CommandText = "SELECT count(*) FROM revisions";
                if (cmd.ExecuteScalar() is not 4L || !reopened.Load(remaining).SequenceEqual(updated))
                    throw new Exception("Failed update was not rolled back");
                cmd.CommandText = """
                    UPDATE revisions SET envelope = (SELECT envelope FROM revisions WHERE object_id <> $id LIMIT 1)
                    WHERE object_id = $id
                    """;
                cmd.Parameters.AddWithValue("$id", remaining.ObjectId.ToString());
                if (cmd.ExecuteNonQuery() != 1) throw new Exception("Substitution test setup failed");
                Fails<InvalidDataException>(() => reopened.Load(remaining));
                Fails<InvalidDataException>(() => reopened.List());
                Fails<InvalidDataException>(() => reopened.Delete(remaining));
                Console.WriteLine("PASS rollback after failed insert and rejection of substituted record bytes");
            }
            Console.WriteLine("PASS Windows record lifecycle, competing writers, deletion, lock and reopen");
            // Restore the prior valid test image after the deliberate substitution.
            File.WriteAllBytes(dbPath, committed);
            var encrypted = File.ReadAllBytes(dbPath);
            var protectedBytes = File.ReadAllBytes(anchorPath);
            if (Directory.GetFiles(folder).Length != 2 || temp.GetDirectories().Length != 1 ||
                encrypted.Length < 4096 || encrypted.AsSpan().StartsWith("SQLite format 3"u8))
                throw new Exception("Unexpected database or leftover staging files");
            foreach (var file in new[] { encrypted, protectedBytes })
            foreach (var marker in new[] { "vault_meta", "key_wrappers", id.ToString(), phrase, phrase.Normalize(),
                markerText, "Offline synthetic marker 92535", remaining.ObjectId.ToString(), "tombstone" })
                if (file.AsSpan().IndexOf(utf8.GetBytes(marker)) >= 0)
                    throw new Exception("Plaintext marker in storage");
            Fails<SqliteException>(() =>
            {
                using var db = new SqliteConnection(new SqliteConnectionStringBuilder {
                    DataSource = dbPath, Mode = SqliteOpenMode.ReadOnly, Pooling = false
                }.ToString());
                db.Open();
                using var query = db.CreateCommand();
                query.CommandText = "SELECT count(*) FROM sqlite_master";
                query.ExecuteScalar();
            });
            var damaged = protectedBytes.ToArray();
            damaged[^1] ^= 1;
            File.WriteAllBytes(anchorPath, damaged);
            Fails<CryptographicException>(() => SqlCipherDatabase.Verify(folder, id, phrase));
            File.WriteAllBytes(anchorPath, protectedBytes);
            encrypted[64] ^= 1;
            File.WriteAllBytes(dbPath, encrypted);
            Fails<SqliteException>(() => SqlCipherDatabase.Verify(folder, id, phrase));
            encrypted[64] ^= 1;
            File.WriteAllBytes(dbPath, encrypted);
            SqlCipherDatabase.Verify(folder, id, phrase);
            File.Delete(anchorPath);
            Fails<FileNotFoundException>(() => SqlCipherDatabase.Verify(folder, id, phrase));
            File.WriteAllBytes(anchorPath, protectedBytes);
            File.Delete(dbPath);
            Fails<SqliteException>(() => SqlCipherDatabase.Verify(folder, id, phrase));
            if (File.Exists(dbPath)) throw new Exception("Verification recreated missing database");
            Console.WriteLine("PASS Windows SQLCipher creation, DPAPI reopen, wrong password and tamper rejection");
            var notesPath = Path.Combine(temp.FullName, "notes");
            const string title = "Synthetic \"trip\" 🔒";
            const string body = "First line\r\ncafé\\folder\t<demo> & /";
            try
            {
                using (var notes = LocalNotes.Open(notesPath, phrase, phrase))
                {
                    Fails<ArgumentException>(() => notes.Save(null, " ", body));
                    Fails<ArgumentException>(() => notes.Save(null, title, new string('x', 8193)));
                    notes.Save(null, title, body);
                    Fails<InvalidDataException>(() => notes.Save(null, "Synthetic", "4111 1111 1111 1111"));
                    Fails<InvalidDataException>(() => notes.Save(null, "OTP: 123456", body));
                    var saved = notes.List().Single();
                    Fails<InvalidDataException>(() => notes.Save(saved, title, "PIN: 1234"));
                    if (notes.Body(saved) != body) throw new Exception("Rejected edit changed the note");
                    var examples = new[] { saved, new NoteSummary(saved.Identity, "Caf\u00e9") };
                    if (LocalNotes.FilterTitles(examples, "  TRIP  ").Single() != saved ||
                        LocalNotes.FilterTitles(examples, "CAFE\u0301").Single() != examples[1] ||
                        LocalNotes.FilterTitles(examples, "First line").Length != 0 ||
                        LocalNotes.FilterTitles(examples, " ").Length != 2)
                        throw new Exception("Note title search failed");
                    Console.WriteLine("PASS title search and rejection of prohibited note inserts and edits");
                    const string secret = "  Fictional \"clé\" 🔒  ";
                    notes.SaveCredential(null, "Example Café", "demo@example.invalid", secret);
                    var mixed = notes.List();
                    var login = mixed.Single(row => row.IsCredential);
                    if (mixed.Length != 2 || LocalNotes.FilterTitles(mixed, "CAFÉ").Single() != login ||
                        LocalNotes.FilterTitles(mixed, "demo@example").Length != 0 ||
                        LocalNotes.FilterTitles(mixed, "Fictional").Length != 0)
                        throw new Exception("Unexpected credential search results");
                    Fails<InvalidOperationException>(() => notes.Body(login with { Kind = VaultItemKind.Note }));
                    Fails<InvalidOperationException>(() => notes.Save(login with { Kind = VaultItemKind.Note }, "x", "y"));
                    Fails<InvalidOperationException>(() => notes.SaveCredential(saved, "x", "y", secret));
                    Fails<ArgumentException>(() => notes.SaveCredential(login, "x", "y", ""));
                    Fails<InvalidDataException>(() => notes.SaveCredential(login, "x", "y", "CVV: 123"));
                    Fails<AuthenticationTagMismatchException>(() => notes.OpenCredential(login, phrase + "x"));
                    var card = new IdentityCard("Employee badge", "Fictional \"Zoë\"", "Example office",
                        "0072", "2024-02-29", "2030-05-01");
                    foreach (var invalid in new[] {
                        new IdentityCard("Badge", "Demo", "Office", "12345"),
                        new IdentityCard("Badge", "Demo", "Office", "１２３４"),
                        new IdentityCard("Badge", "Demo", "Office", "012"),
                        new IdentityCard("Badge", "Demo", "Office", issuedOn: "2023-02-29"),
                        new IdentityCard("Badge", "Demo", "Office", "", "2026-01-01", "2025-12-31"),
                        new IdentityCard("Badge 1234 5678 9012", "Demo", "Office"),
                        new IdentityCard("Badge", "Demo", "CVV 345"),
                        new IdentityCard("Badge", " ", "Office") })
                        Fails<ArgumentException>(() => notes.SaveIdentity(null, invalid));
                    Fails<InvalidOperationException>(() => notes.SaveIdentity(saved, card));
                    notes.SaveIdentity(null, card);
                    var cards = notes.List();
                    var badge = cards.Single(row => row.Kind == VaultItemKind.Identity);
                    if (cards.Length != 3 || LocalNotes.FilterTitles(cards, "BADGE").Single() != badge ||
                        new[] { "Zoë", "office", "0072", "2030" }.Any(q => LocalNotes.FilterTitles(cards, q).Length != 0))
                        throw new Exception("Identity search exposed private fields");
                    Fails<InvalidOperationException>(() => notes.Save(badge with { Kind = VaultItemKind.Note }, "a", "b"));
                    Fails<AuthenticationTagMismatchException>(() => notes.OpenIdentity(badge, phrase + "x"));
                    var payment = new PaymentReference("Fictional Bank", "0039", 12, 2037, "Café travel");
                    foreach (var invalid in new PaymentReference[] {
                        new("Bank", "4111111111111111", 1, 2030), new("Bank", "１２３４", 1, 2030),
                        new("Bank", "123", 1, 2030), new("Bank", "1234", 0, 2030),
                        new("Bank", "1234", 13, 2030), new("Bank", "1234", 1, 1999),
                        new("Bank", "1234", 1, 2200), new("CVV 123", "1234", 1, 2030),
                        new("Bank", "1234", 1, 2030, "4111 1111 1111 1111"), new(" ", "1234", 1, 2030) })
                        Fails<ArgumentException>(() => notes.SavePayment(null, invalid));
                    Fails<InvalidOperationException>(() => notes.SavePayment(badge, payment));
                    notes.SavePayment(null, payment);
                    var all = notes.List();
                    var reference = all.Single(row => row.Kind == VaultItemKind.Payment);
                    if (all.Length != 4 || LocalNotes.FilterTitles(all, "TRAVEL").Single() != reference ||
                        new[] { "Fictional Bank", "0039", "2037" }.Any(q => LocalNotes.FilterTitles(all, q).Length != 0))
                        throw new Exception("Unexpected payment search results");
                    Fails<InvalidOperationException>(() => notes.Save(reference with { Kind = VaultItemKind.Note }, "x", "y"));
                    Fails<AuthenticationTagMismatchException>(() => notes.OpenPayment(reference, phrase + "x"));
                }
                using (var resumed = LocalNotes.Open(notesPath, phrase))
                {
                    var badge = resumed.List().Single(row => row.Kind == VaultItemKind.Identity);
                    var reference = resumed.List().Single(row => row.Kind == VaultItemKind.Payment);
                    var payment = resumed.OpenPayment(reference, phrase);
                    if (payment.Issuer != "Fictional Bank" || payment.Nickname != "Café travel" ||
                        payment.Last4 != "0039" || payment.ExpiryMonth != 12 || payment.ExpiryYear != 2037)
                        throw new Exception("Payment reference round trip failed");
                    resumed.SavePayment(reference, new PaymentReference("Demo Bank", "0001", 1, 2038));
                    Fails<InvalidOperationException>(() => resumed.Delete(reference));
                    var replacement = resumed.List().Single(row => row.Kind == VaultItemKind.Payment);
                    if (replacement.Title != "Demo Bank" || replacement.Identity.ObjectId != reference.Identity.ObjectId ||
                        resumed.OpenPayment(replacement, phrase).Last4 != "0001")
                        throw new Exception("Payment reference edit failed");
                    resumed.Delete(replacement);
                    Console.WriteLine("PASS payment validation, private search, reauthentication, reopen, edit and deletion");
                    var card = resumed.OpenIdentity(badge, phrase);
                    if (card.DocumentType != "Employee badge" || card.Holder != "Fictional \"Zoë\"" ||
                        card.Issuer != "Example office" || card.Last4 != "0072" ||
                        card.IssuedOn != "2024-02-29" || card.ExpiresOn != "2030-05-01")
                        throw new Exception("Identity round trip failed");
                    resumed.SaveIdentity(badge, new IdentityCard("Visitor badge", "Demo", "Office"));
                    Fails<InvalidOperationException>(() => resumed.Delete(badge));
                    var visitor = resumed.List().Single(row => row.Kind == VaultItemKind.Identity);
                    var changed = resumed.OpenIdentity(visitor, phrase);
                    if (visitor.Identity.ObjectId != badge.Identity.ObjectId || visitor.Title != "Visitor badge" ||
                        changed.Last4 != "" || changed.IssuedOn != "" || changed.ExpiresOn != "")
                        throw new Exception("Identity edit failed");
                    resumed.Delete(visitor);
                    Console.WriteLine("PASS identity validation, private search, reauthentication, reopen, edit and deletion");
                    var login = resumed.List().Single(row => row.IsCredential);
                    var fields = resumed.OpenCredential(login, phrase);
                    if (fields.Username != "demo@example.invalid" || fields.Password != "  Fictional \"clé\" 🔒  ")
                        throw new Exception("Credential round trip failed");
                    resumed.SaveCredential(login, "Edited service", "changed", "Changed synthetic phrase");
                    Fails<InvalidOperationException>(() => resumed.Delete(login));
                    var edited = resumed.List().Single(row => row.IsCredential);
                    if (edited.Identity.ObjectId != login.Identity.ObjectId || edited.Title != "Edited service" ||
                        resumed.OpenCredential(edited, phrase).Password != "Changed synthetic phrase")
                        throw new Exception("Credential edit failed");
                    resumed.Delete(edited);
                    Console.WriteLine("PASS mixed records, private search, credential reauthentication, edit and deletion");
                }
                using var unlocked = LocalNotes.Open(notesPath, phrase);
                var item = unlocked.List().Single();
                if (item.Title != title || unlocked.Body(item) != body) throw new Exception("Note round trip failed");
                unlocked.Save(item, "Edited", "Updated");
                item = unlocked.List().Single();
                if (unlocked.Body(item) != "Updated") throw new Exception("Note edit failed");
                unlocked.Delete(item);
                if (unlocked.List().Length != 0) throw new Exception("Note delete failed");
                Console.WriteLine("PASS local notes creation, reopen, Unicode, edit and deletion");
            }
            finally
            {
                if (Directory.Exists(notesPath))
                {
                    File.Delete(Path.Combine(notesPath, "vault.db"));
                    File.Delete(Path.Combine(notesPath, "local.dpapi"));
                    Directory.Delete(notesPath);
                }
            }
        }
        finally
        {
            if (Directory.Exists(folder))
            {
                File.Delete(dbPath);
                File.Delete(dbPath + "-journal");
                File.Delete(anchorPath);
                Directory.Delete(folder);
            }
            temp.Delete();
        }
    }

    private const string SpillMarker = "Synthetic journal probe 84675";

    private static byte[] PendingAnchor(byte[] before, byte[] after)
    {
        var purpose = "Wallet/local/empty-vault/v1"u8.ToArray();
        var scope = DataProtectionScope.CurrentUser;
        var first = ProtectedData.Unprotect(before, purpose, scope);
        var last = ProtectedData.Unprotect(after, purpose, scope);
        var pending = new byte[192];
        try
        {
            if (first.Length != 160 || last.Length != 160) throw new Exception("Unsettled checkpoint");
            first.CopyTo(pending, 0);
            last.AsSpan(128).CopyTo(pending.AsSpan(160));
            return ProtectedData.Protect(pending, purpose, scope);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(first);
            CryptographicOperations.ZeroMemory(last);
            CryptographicOperations.ZeroMemory(pending);
        }
    }

    public static void HoldWrite()
    {
        var folder = Console.ReadLine() ?? throw new InvalidDataException();
        using var db = OpenSyntheticDatabase(Path.Combine(folder, "vault.db"), Path.Combine(folder, "local.dpapi"));
        using var cmd = db.CreateCommand();
        cmd.CommandText = "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA cache_size=5;";
        cmd.ExecuteNonQuery();
        using var tx = db.BeginTransaction();
        cmd.Transaction = tx;
        // Force dirty pages out of the cache while the transaction is still uncommitted.
        cmd.CommandText = """
            UPDATE revisions SET envelope=CAST($marker AS BLOB);
            CREATE TABLE spill(value TEXT);
            WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<128)
            INSERT INTO spill SELECT $marker || hex(zeroblob(2048)) FROM n;
            """;
        cmd.Parameters.AddWithValue("$marker", SpillMarker);
        cmd.ExecuteNonQuery();
        Console.WriteLine("pending");
        Console.ReadLine();
    }

    private static void InterruptWrite(string folder, string phrase, string marker, Guid objectId)
    {
        var start = new ProcessStartInfo(Environment.ProcessPath!) {
            UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true,
            CreateNoWindow = true
        };
        if (Path.GetFileNameWithoutExtension(start.FileName).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            start.ArgumentList.Add(typeof(WindowsStorageTests).Assembly.Location);
        start.ArgumentList.Add("--interrupt-test-write");
        var path = Path.Combine(folder, "vault.db");
        var size = new FileInfo(path).Length;
        using var child = Process.Start(start)!;
        try
        {
            child.StandardInput.WriteLine(folder);
            if (child.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(30)).GetAwaiter().GetResult() != "pending" ||
                new FileInfo(path).Length <= size || new FileInfo(path + "-journal").Length <= 512)
                throw new Exception("Expected a live rollback journal and spilled pages");
            foreach (var file in Directory.GetFiles(folder))
            {
                using var stream = File.Open(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var bytes = new byte[checked((int)stream.Length)];
                stream.ReadExactly(bytes);
                foreach (var value in new[] { phrase, phrase.Normalize(), marker, "Offline synthetic marker 92535",
                    objectId.ToString(), SpillMarker, "vault_meta", "revisions" })
                foreach (var encoding in new[] { System.Text.Encoding.UTF8, System.Text.Encoding.Unicode })
                    if (bytes.AsSpan().IndexOf(encoding.GetBytes(value)) >= 0)
                        throw new Exception("Plaintext marker in active storage");
            }
        }
        finally
        {
            if (!child.HasExited) child.Kill();
            child.WaitForExit();
        }
        if (!File.Exists(path + "-journal") || child.ExitCode == 0)
            throw new Exception("Writer did not terminate mid-transaction");
    }

    // Test-only second connection to inject failures into this disposable synthetic database.
    private static SqliteConnection OpenSyntheticDatabase(string path, string anchorPath)
    {
        var db = new SqliteConnection(new SqliteConnectionStringBuilder {
            DataSource = path, Mode = SqliteOpenMode.ReadWrite, Pooling = false
        }.ToString());
        try
        {
            db.Open();
            byte[] anchor = ProtectedData.Unprotect(File.ReadAllBytes(anchorPath),
                "Wallet/local/empty-vault/v1"u8.ToArray(), DataProtectionScope.CurrentUser);
            try
            {
                if (SQLitePCL.raw.sqlite3_key(db.Handle!, anchor.AsSpan(0, 32)) != SQLitePCL.raw.SQLITE_OK)
                    throw new Exception("Test database connection failed");
            }
            finally { CryptographicOperations.ZeroMemory(anchor); }
            return db;
        }
        catch { db.Dispose(); throw; }
    }
}
