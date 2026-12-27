using System.Runtime.Versioning;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using Wallet.Application.Services;
using Wallet.Security.Cryptography;

namespace Wallet.Infrastructure.Database;

// Windows local vault prototype. Connections are never pooled across lock boundaries.
[SupportedOSPlatform("windows")]
public static class SqlCipherDatabase
{
    private const string Database = "vault.db";
    private const string Anchor = "local.dpapi";
    private static readonly byte[] Purpose = "Wallet/local/empty-vault/v1"u8.ToArray();

    private static SqliteConnection Connect(string folder, byte[] key, bool create, bool writable = false)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder {
            DataSource = Path.Combine(folder, Database),
            Mode = create ? SqliteOpenMode.ReadWriteCreate :
                writable ? SqliteOpenMode.ReadWrite : SqliteOpenMode.ReadOnly,
            Cache = SqliteCacheMode.Private, Pooling = false
        }.ToString());
        try
        {
            connection.Open();
            if (SQLitePCL.raw.sqlite3_key(connection.Handle!, key) != SQLitePCL.raw.SQLITE_OK)
                throw new CryptographicException("Database key rejected.");
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "PRAGMA cipher_version";
            if (cmd.ExecuteScalar() is not string version || !version.StartsWith("4.", StringComparison.Ordinal))
                throw new CryptographicException("SQLCipher 4 required.");
            cmd.CommandText = "PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF; PRAGMA cipher_memory_security=ON;";
            cmd.ExecuteNonQuery();
            cmd.CommandText = "PRAGMA temp_store";
            if (cmd.ExecuteScalar() is not 2L) throw new InvalidOperationException("Memory temp store required.");
            return connection;
        }
        catch { connection.Dispose(); throw; }
    }

    // The parent must be an existing application-private directory on a local volume.
    public static Guid Create(string directory, string password, string confirmation)
    {
        if (!PasswordPolicy.Check(password, confirmation).Accepted)
            throw new ArgumentException("Invalid enrollment password.");
        var target = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
        if (Path.Exists(target)) throw new IOException("Vault path already exists.");
        var parent = Directory.GetParent(target) ?? throw new IOException();
        if (!parent.Exists) throw new DirectoryNotFoundException();
        var stage = Path.Combine(parent.FullName, ".enrolling-" + Guid.NewGuid().ToString("N"));
        var vault = Guid.NewGuid();
        Directory.CreateDirectory(stage);
        var root = new byte[32];
        var key = new byte[32];
        try
        {
            RandomNumberGenerator.Fill(root);
            RandomNumberGenerator.Fill(key);
            var wrapper = PasswordWrapper.Wrap(root, password, vault, 1);
            var wire = PasswordWrapperCodec.Encode(wrapper);
            var check = PasswordWrapperCodec.LocalCheckpoint(root, vault, 1, wrapper.Wrapper);
            CryptographicOperations.ZeroMemory(root);
            // V1 layout: database key, vault UUID, wrapper UUID, root check, wrapper digest.
            byte[] anchor = [.. key, .. vault.ToByteArray(true), .. wrapper.Wrapper.ToByteArray(true),
                .. check, .. SHA256.HashData(wire), .. SHA256.HashData(ReadOnlySpan<byte>.Empty)];
            CryptographicOperations.ZeroMemory(check);
            try
            {
                var blob = ProtectedData.Protect(anchor, Purpose, DataProtectionScope.CurrentUser);
                using var file = new FileStream(Path.Combine(stage, Anchor), FileMode.CreateNew, FileAccess.Write);
                file.Write(blob);
                file.Flush(flushToDisk: true);
            }
            finally { CryptographicOperations.ZeroMemory(anchor); }
            using (var db = Connect(stage, key, true))
            {
                using var cmd = db.CreateCommand();
                cmd.CommandText = "PRAGMA journal_mode=DELETE";
                if (cmd.ExecuteScalar() as string != "delete") throw new IOException("Unexpected journal mode.");
                cmd.CommandText = "PRAGMA synchronous=FULL";
                cmd.ExecuteNonQuery();
                using var tx = db.BeginTransaction();
                cmd.Transaction = tx;
                cmd.CommandText = """
                    CREATE TABLE vault_meta (
                        vault_id TEXT PRIMARY KEY NOT NULL, epoch INTEGER NOT NULL,
                        schema_version INTEGER NOT NULL, protocol_version INTEGER NOT NULL,
                        checkpoint BLOB NOT NULL
                    ) STRICT;
                    CREATE TABLE key_wrappers (
                        wrapper_id TEXT PRIMARY KEY NOT NULL, vault_id TEXT NOT NULL REFERENCES vault_meta,
                        envelope BLOB NOT NULL
                    ) STRICT;
                    INSERT INTO vault_meta VALUES ($vault,1,1,1,$digest);
                    INSERT INTO key_wrappers VALUES ($wrapper,$vault,$wire);
                    """;
                cmd.Parameters.AddWithValue("$vault", vault.ToString());
                cmd.Parameters.AddWithValue("$wrapper", wrapper.Wrapper.ToString());
                cmd.Parameters.AddWithValue("$digest", SHA256.HashData(wire));
                cmd.Parameters.AddWithValue("$wire", wire);
                cmd.ExecuteNonQuery();
                tx.Commit();
            }
            Verify(stage, vault, password);
            Directory.Move(stage, target);
            return vault;
        }
        catch
        {
            // Only remove known files in this attempt's unpublished directory.
            foreach (var name in new[] { Database + "-journal", Database, Anchor })
                File.Delete(Path.Combine(stage, name));
            Directory.Delete(stage);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(root);
        }
    }

    public static void Verify(string directory, Guid expectedVault, string password)
    {
        using var verified = Authenticate(directory, expectedVault, password, false);
    }

    public static VaultSession Unlock(string directory, Guid expectedVault, string password) =>
        Authenticate(directory, expectedVault, password, true);

    internal static Guid LocalVaultId(string folder)
    {
        var anchor = ReadAnchor(folder);
        try
        {
            if (anchor.Length is not (128 or 160 or 192)) throw new InvalidDataException();
            return new Guid(anchor.AsSpan(32, 16), true);
        }
        finally { CryptographicOperations.ZeroMemory(anchor); }
    }

    private static byte[] ReadAnchor(string folder)
    {
        byte[] blob;
        using (var file = File.Open(Path.Combine(folder, Anchor), FileMode.Open, FileAccess.Read,
            FileShare.Read | FileShare.Delete))
        {
            if (file.Length is < 1 or > 16384) throw new InvalidDataException();
            blob = new byte[(int)file.Length];
            file.ReadExactly(blob);
        }
        return ProtectedData.Unprotect(blob, Purpose, DataProtectionScope.CurrentUser);
    }

    // Call only while holding the vault's SQLite transaction. The first 128 bytes
    // remain fixed. A pending commit permits exactly the previous and proposed digests.
    internal static void CheckHistory(string folder, byte[] binding, byte[] current,
        byte[]? proposed, bool writable, bool allowLegacy)
    {
        var anchor = ReadAnchor(folder);
        try
        {
            if (anchor.Length is not (128 or 160 or 192) ||
                !CryptographicOperations.FixedTimeEquals(SHA256.HashData(anchor.AsSpan(0, 128)), binding))
                throw new InvalidDataException("Local vault identity changed.");
            if (anchor.Length == 128 ? !allowLegacy :
                !current.AsSpan().SequenceEqual(anchor.AsSpan(128, 32)) &&
                !(anchor.Length == 192 && current.AsSpan().SequenceEqual(anchor.AsSpan(160, 32))))
                throw new InvalidDataException("Unexpected local revision history.");
            if (!writable || (anchor.Length == 160 && proposed == null)) return;
            var next = new byte[proposed == null ? 160 : 192];
            byte[] blob;
            try
            {
                anchor.AsSpan(0, 128).CopyTo(next);
                current.CopyTo(next, 128);
                proposed?.CopyTo(next, 160);
                blob = ProtectedData.Protect(next, Purpose, DataProtectionScope.CurrentUser);
            }
            finally { CryptographicOperations.ZeroMemory(next); }
            var path = Path.Combine(folder, Anchor);
            var stage = path + "." + Guid.NewGuid().ToString("N") + ".pending";
            var stream = new FileStream(stage, FileMode.CreateNew, FileAccess.Write);
            try
            {
                using (stream)
                {
                    stream.Write(blob);
                    stream.Flush(flushToDisk: true);
                }
                File.Move(stage, path, overwrite: true);
            }
            catch { File.Delete(stage); throw; }
        }
        finally { CryptographicOperations.ZeroMemory(anchor); }
    }

    private static VaultSession Authenticate(string directory, Guid expectedVault, string password, bool writable)
    {
        var folder = Path.GetFullPath(directory);
        var anchor = ReadAnchor(folder);
        try
        {
            if (anchor.Length is not (128 or 160 or 192) || new Guid(anchor.AsSpan(32, 16), true) != expectedVault)
                throw new InvalidDataException("Unexpected vault.");
            var wrapper = new Guid(anchor.AsSpan(48, 16), true);
            var key = anchor[..32];
            SqliteConnection db;
            try { db = Connect(folder, key, false, writable); }
            finally { CryptographicOperations.ZeroMemory(key); }
            try
            {
                using var cmd = db.CreateCommand();
                cmd.CommandText = """
                    SELECT w.envelope FROM vault_meta m JOIN key_wrappers w ON w.vault_id=m.vault_id
                    WHERE m.vault_id=$vault AND m.epoch=1 AND m.protocol_version=1 AND m.schema_version=1
                    AND w.wrapper_id=$wrapper AND m.checkpoint=$digest AND length(w.envelope) BETWEEN 1 AND 1024
                    """;
                cmd.Parameters.AddWithValue("$vault", expectedVault.ToString());
                cmd.Parameters.AddWithValue("$wrapper", wrapper.ToString());
                cmd.Parameters.AddWithValue("$digest", anchor[96..128]);
                if (cmd.ExecuteScalar() is not byte[] wire ||
                    !CryptographicOperations.FixedTimeEquals(SHA256.HashData(wire), anchor.AsSpan(96, 32)))
                    throw new InvalidDataException("Missing or changed vault checkpoint.");
                var check = anchor[64..96];
                byte[] root;
                try { root = PasswordWrapperCodec.RecoverLocal(wire, password, expectedVault, 1, wrapper, check); }
                finally { CryptographicOperations.ZeroMemory(check); }
                try { return new VaultSession(db, root, expectedVault, writable, folder,
                    SHA256.HashData(anchor.AsSpan(0, 128))); }
                catch { CryptographicOperations.ZeroMemory(root); throw; }
            }
            catch { db.Dispose(); throw; }
        }
        finally { CryptographicOperations.ZeroMemory(anchor); }
    }
}
