using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using Wallet.Infrastructure.Database;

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
            var encrypted = File.ReadAllBytes(dbPath);
            var protectedBytes = File.ReadAllBytes(anchorPath);
            if (Directory.GetFiles(folder).Length != 2 || temp.GetDirectories().Length != 1 ||
                encrypted.Length < 4096 || encrypted.AsSpan().StartsWith("SQLite format 3"u8))
                throw new Exception("Unexpected database or leftover staging files");
            foreach (var file in new[] { encrypted, protectedBytes })
            foreach (var marker in new[] { "vault_meta", "key_wrappers", id.ToString(), phrase, phrase.Normalize() })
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
        }
        finally
        {
            if (Directory.Exists(folder))
            {
                File.Delete(dbPath);
                File.Delete(anchorPath);
                Directory.Delete(folder);
            }
            temp.Delete();
        }
    }
}
