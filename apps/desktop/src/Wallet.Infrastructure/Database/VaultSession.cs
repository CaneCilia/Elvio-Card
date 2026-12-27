using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using Wallet.Security.Cryptography;

namespace Wallet.Infrastructure.Database;

// Single-vault, epoch-one offline store. Dispose to lock and close the unpooled connection.
public sealed class VaultSession : IDisposable
{
    private readonly object gate = new();
    private readonly SqliteConnection db;
    private readonly byte[] root;
    private readonly Guid vault;
    private bool locked;

    private readonly string directory;
    private readonly byte[] binding;

    internal VaultSession(SqliteConnection connection, byte[] key, Guid id, bool writable,
        string folder, byte[] anchorBinding)
    {
        db = connection;
        root = key;
        vault = id;
        directory = folder;
        binding = anchorBinding;
        using var cmd = db.CreateCommand();
        cmd.CommandText = "PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;";
        cmd.ExecuteNonQuery();
        using var tx = db.BeginTransaction(deferred: !writable);
        cmd.Transaction = tx;
        cmd.CommandText = "PRAGMA user_version";
        var version = (long)cmd.ExecuteScalar()!;
        switch (version)
        {
            case 0L when !writable:
                CheckHistory(SHA256.HashData(ReadOnlySpan<byte>.Empty), writable: false, legacy: true);
                return;
            case 0L:
                cmd.CommandText = """
                    CREATE TABLE revisions (
                        object_id TEXT NOT NULL,
                        revision_id TEXT NOT NULL PRIMARY KEY,
                        parent_id TEXT UNIQUE,
                        envelope BLOB NOT NULL CHECK(length(envelope) BETWEEN 1 AND 1400000),
                        UNIQUE(object_id, revision_id),
                        FOREIGN KEY(object_id, parent_id) REFERENCES revisions(object_id, revision_id)
                    ) STRICT;
                    CREATE UNIQUE INDEX initial_revision ON revisions(object_id) WHERE parent_id IS NULL;
                    PRAGMA user_version=1;
                    """;
                cmd.ExecuteNonQuery();
                break;
            case 1L or 2L: break;
            default: throw new NotSupportedException("Unsupported local storage version.");
        }
        CheckHistory(History(tx), writable: writable, legacy: version < 2);
        if (writable && version < 2)
        {
            cmd.CommandText = "PRAGMA user_version=2";
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }

    private void CheckHistory(byte[] current, byte[]? proposed = null, bool writable = true, bool legacy = false)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        SqlCipherDatabase.CheckHistory(directory, binding, current, proposed, writable, legacy);
    }

    // Hash fixed-size row digests in deterministic order, including deleted and superseded revisions.
    private byte[] History(SqliteTransaction tx)
    {
        using var cmd = db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            SELECT object_id, revision_id, parent_id, envelope FROM revisions ORDER BY revision_id COLLATE BINARY
            """;
        using var rows = cmd.ExecuteReader();
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        while (rows.Read())
        {
            var header = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new string?[] {
                rows.GetString(0), rows.GetString(1), rows.IsDBNull(2) ? null : rows.GetString(2)
            });
            hash.AppendData(SHA256.HashData(header));
            hash.AppendData(SHA256.HashData((byte[])rows[3]));
        }
        return hash.GetHashAndReset();
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (locked) return;
            locked = true;
            CryptographicOperations.ZeroMemory(root);
            db.Dispose();
        }
    }

    // A local head has no successor. Both the initial revision and each successor are unique.
    private const string Heads = """
        SELECT r.object_id, r.revision_id, r.parent_id, r.envelope FROM revisions r
        WHERE NOT EXISTS (SELECT 1 FROM revisions child WHERE child.parent_id=r.revision_id)
        """;

    private (RecordIdentity Identity, byte[]? Payload) Authenticate(SqliteDataReader reader)
    {
        var id = new RecordIdentity(vault, 1, Guid.ParseExact(reader.GetString(0), "D"),
            Guid.ParseExact(reader.GetString(1), "D"));
        Guid? parent = reader.IsDBNull(2) ? null : Guid.ParseExact(reader.GetString(2), "D");
        var payload = RecordCodec.OpenLocalHead((byte[])reader[3], id, root, parent);
        return (id, payload);
    }

    public IReadOnlyList<RecordIdentity> List() => List((id, _) => id);

    internal IReadOnlyList<T> List<T>(Func<RecordIdentity, byte[], T> select)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(locked, this);
            using var tx = db.BeginTransaction(deferred: false);
            CheckHistory(History(tx));
            using var cmd = db.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = Heads + " ORDER BY r.object_id";
            using var reader = cmd.ExecuteReader();
            var result = new List<T>();
            while (reader.Read())
            {
                var (id, payload) = Authenticate(reader);
                if (payload == null) continue;
                try { result.Add(select(id, payload)); }
                finally { CryptographicOperations.ZeroMemory(payload); }
            }
            return result;
        }
    }

    // The caller owns the returned plaintext and must clear it after use.
    public byte[] Load(RecordIdentity expected)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(locked, this);
            using var tx = db.BeginTransaction(deferred: false);
            CheckHistory(History(tx));
            return ReadCurrent(expected, tx);
        }
    }

    private byte[] ReadCurrent(RecordIdentity expected, SqliteTransaction? tx)
    {
        if (expected.Vault != vault || expected.Epoch != 1)
            throw new ArgumentException("Unexpected vault or epoch.");
        using var cmd = db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = Heads + " AND r.object_id=$object";
        cmd.Parameters.AddWithValue("$object", expected.ObjectId.ToString());
        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) throw new KeyNotFoundException();
        var (id, payload) = Authenticate(reader);
        if (payload == null) throw new KeyNotFoundException();
        try
        {
            if (id != expected || reader.Read())
                throw new InvalidOperationException("The current revision changed. Reload before editing.");
            return payload;
        }
        catch { CryptographicOperations.ZeroMemory(payload); throw; }
    }

    public RecordIdentity Add(ReadOnlySpan<byte> canonical) => Write(null, canonical, false);
    public RecordIdentity Edit(RecordIdentity expected, ReadOnlySpan<byte> canonical) =>
        Write(expected, canonical, false);
    public void Delete(RecordIdentity expected) => Write(expected, default, true);

    private RecordIdentity Write(RecordIdentity? expected, ReadOnlySpan<byte> canonical, bool delete)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(locked, this);
            if (!delete && canonical.Length is < 1 or > 1048576)
                throw new ArgumentException("Invalid payload length.");
            using var tx = db.BeginTransaction(deferred: false);
            var before = History(tx);
            CheckHistory(before);
            if (expected is { } current) CryptographicOperations.ZeroMemory(ReadCurrent(current, tx));
            var objectId = expected?.ObjectId ?? Guid.NewGuid();
            var bytes = canonical.ToArray();
            RecordEnvelope envelope;
            try
            {
                envelope = delete ? RecordEnvelope.SealDeletion(root, expected!.Value)
                    : RecordEnvelope.Seal(root, vault, 1, objectId,
                        expected is { } prior ? [prior.Revision] : [], bytes);
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
            using var cmd = db.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO revisions(object_id,revision_id,parent_id,envelope)
                VALUES ($object,$revision,$parent,$wire)
                """;
            cmd.Parameters.AddWithValue("$object", objectId.ToString());
            cmd.Parameters.AddWithValue("$revision", envelope.Revision.ToString());
            cmd.Parameters.AddWithValue("$parent", (object?)expected?.Revision.ToString() ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$wire", RecordCodec.Encode(envelope));
            if (cmd.ExecuteNonQuery() != 1) throw new InvalidDataException("Revision was not stored.");
            CheckHistory(before, History(tx));
            tx.Commit();
            // Another writer may already have advanced the database. Reconcile under its lock.
            using var finish = db.BeginTransaction(deferred: false);
            CheckHistory(History(finish));
            finish.Commit();
            return new RecordIdentity(vault, 1, objectId, envelope.Revision);
        }
    }
}
