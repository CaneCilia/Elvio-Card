package com.elviocard;

import android.content.Context;
import android.database.Cursor;
import com.elviocard.security.DeviceDatabaseKey;
import com.elviocard.security.LocalRecords;
import java.io.File;
import java.util.*;
import net.zetetic.database.sqlcipher.SQLiteDatabase;

final class RecordDatabase implements LocalRecords.Storage, AutoCloseable {
    private final Object gate;
    private final Runnable check;
    private SQLiteDatabase db;
    private byte[] connectionKey;

    RecordDatabase(Context context, UUID vault, boolean create, Object gate, Runnable check) throws Exception {
        this.gate = gate;
        this.check = check;
        System.loadLibrary("sqlcipher");
        try {
            File file = new File(context.getNoBackupFilesDir(), vault + ".db");
            if (create) DeviceDatabaseKey.enroll(context, vault);
            byte[] key = DeviceDatabaseKey.load(context, vault);
            try {
                // SQLCipher retains its byte array for the connection pool.
                connectionKey = key.clone();
                db = SQLiteDatabase.openDatabase(file.getPath(), connectionKey, null,
                    create ? SQLiteDatabase.CREATE_IF_NECESSARY : SQLiteDatabase.OPEN_READWRITE,
                    (corrupt, exception) -> { throw new IllegalStateException(); }, null);
            } finally { Arrays.fill(key, (byte) 0); }
            try (Cursor c = db.rawQuery("PRAGMA cipher_version", new String[0])) {
                if (!c.moveToFirst() || c.getString(0).isEmpty()) throw new IllegalStateException();
            }
            if (create) db.execSQL("CREATE TABLE records(id TEXT PRIMARY KEY,rev TEXT NOT NULL,wire BLOB NOT NULL)");
        } catch (Exception | LinkageError failure) {
            close();
            throw failure;
        }
    }

    @Override public void close() {
        try {
            if (db != null) db.close();
        } finally {
            db = null;
            if (connectionKey != null) Arrays.fill(connectionKey, (byte) 0);
            connectionKey = null;
        }
    }

    public List<byte[]> list() {
        List<byte[]> out = new ArrayList<>();
        try (Cursor c = db.rawQuery("SELECT wire FROM records WHERE id <> 'header'", new String[0])) {
            while (c.moveToNext()) out.add(c.getBlob(0));
        }
        return out;
    }

    public byte[] read(String id) {
        try (Cursor c = db.rawQuery("SELECT wire FROM records WHERE id=?", new String[]{id})) {
            if (!c.moveToFirst()) throw new IllegalStateException();
            return c.getBlob(0);
        }
    }

    public void write(String id, String previous, String revision, byte[] wire) {
        synchronized (gate) {
            check.run();
            db.beginTransaction();
            try {
                if (previous == null) {
                    db.execSQL("INSERT INTO records VALUES(?,?,?)", new Object[]{id,revision,wire});
                } else if (wire == null) {
                    db.execSQL("DELETE FROM records WHERE id=? AND rev=?", new Object[]{id,previous});
                } else {
                    db.execSQL("UPDATE records SET rev=?,wire=? WHERE id=? AND rev=?",
                        new Object[]{revision,wire,id,previous});
                }
                try (Cursor c = db.rawQuery("SELECT changes()", new String[0])) {
                    if (!c.moveToFirst() || c.getInt(0) != 1) throw new IllegalStateException();
                }
                db.setTransactionSuccessful();
            } finally { db.endTransaction(); }
        }
    }
}
