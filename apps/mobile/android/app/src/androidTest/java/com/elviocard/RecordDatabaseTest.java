package com.elviocard;

import android.content.Context;
import androidx.test.platform.app.InstrumentationRegistry;
import com.elviocard.security.LocalRecords;
import java.io.File;
import java.io.FileInputStream;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import static org.junit.Assert.*;

public final class RecordDatabaseTest {
    @Test public void deviceKeyAndEncryptedDatabaseRoundTrip() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        UUID vault = UUID.randomUUID();
        Object gate = new Object();
        AtomicBoolean locked = new AtomicBoolean();
        Runnable check = () -> { if (locked.get()) throw new IllegalStateException(); };
        String password = "Only a fictional test phrase";
        String note = "{\"archived\":false,\"attachment_refs\":[],\"fields\":{\"category\":\"Note\",\"notes\":\"Private test\"}," +
            "\"payload_schema\":1,\"record_type\":\"document\",\"title\":\"Example\"}";
        File base = context.getNoBackupFilesDir();
        File file = new File(base, vault + ".db");
        File key = new File(base, "database-" + vault + ".v1.sealed");
        assertFalse(file.exists() || key.exists());
        try {
            try (RecordDatabase db = new RecordDatabase(context, vault, true, gate, check);
                 LocalRecords records = new LocalRecords(db, vault, password, true)) {
                records.execute("save", "", "", "", note);
                locked.set(true);
                assertThrows(IllegalStateException.class, () -> records.execute("save", "", "", "", note));
            }
            try (FileInputStream input = new FileInputStream(file)) {
                byte[] header = new byte[16];
                assertEquals(16, input.read(header));
                assertFalse(new String(header, "US-ASCII").startsWith("SQLite format 3"));
            }
            locked.set(false);
            try (RecordDatabase db = new RecordDatabase(context, vault, false, gate, check);
                 LocalRecords records = new LocalRecords(db, vault, password, false)) {
                JSONArray rows = new JSONArray(records.execute("list", "", "", "", ""));
                assertEquals(1, rows.length());
                JSONObject row = rows.getJSONObject(0);
                String id = row.getString("id"), rev = row.getString("revision");
                assertEquals(note, records.execute("read", id, rev, password, ""));
                records.execute("save", id, rev, password, note.replace("Example", "Updated"));
                assertThrows(IllegalStateException.class, () -> db.write(id, rev, null, null));
                JSONObject updated = new JSONArray(records.execute("list", "", "", "", "")).getJSONObject(0);
                assertEquals("Updated", updated.getString("title"));
                records.execute("delete", id, updated.getString("revision"), password, "");
                assertTrue(db.list().isEmpty());
            }
        } finally {
            for (File created : new File[]{file, key})
                if (created.exists()) assertTrue(created.delete());
        }
    }
}