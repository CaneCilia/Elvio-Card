package com.elviocard.security;

import com.google.gson.JsonObject;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.UUID;

/** Create-only local WLT1 blobs. The trusted native caller supplies an app-private no-backup directory. */
public final class NoteWriter implements AutoCloseable {
    private final File directory;
    private final UUID vault;
    private final long epoch;
    private final String handle = UUID.randomUUID().toString();
    private final byte[] root;
    private boolean closed;

    public NoteWriter(File base, UUID vault, long epoch, byte[] root) {
        if (base == null || !base.isDirectory() || vault.version() != 4 || vault.variant() != 2 ||
                epoch < 1 || epoch > 9007199254740991L || root.length != 32)
            throw new IllegalArgumentException("Invalid vault");
        this.directory = new File(base, vault.toString());
        this.vault = vault;
        this.epoch = epoch;
        this.root = root.clone();
    }

    public String handle() { return handle; }

    private void check(String token) {
        if (closed || !handle.equals(token)) throw new IllegalStateException("Vault unavailable");
    }

    public synchronized void lock(String token) {
        if (!handle.equals(token)) throw new IllegalStateException("Vault unavailable");
        close();
    }

    @Override public synchronized void close() {
        closed = true;
        Arrays.fill(root, (byte) 0);
    }

    private static boolean blank(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (!Character.isWhitespace(c) && !Character.isSpaceChar(c) && c != 0xfeff && c != 0x85)
                return false;
        }
        return true;
    }

    private synchronized RecordEnvelope seal(String token, byte[] bytes) throws GeneralSecurityException {
        check(token);
        RecordCodec.validate(bytes, true);
        JsonObject note = RecordCodec.parse(bytes);
        JsonObject fields = note.getAsJsonObject("fields");
        if (!"document".equals(note.get("record_type").getAsString()) ||
                note.get("archived").getAsBoolean() || note.getAsJsonArray("attachment_refs").size() != 0 ||
                !"Note".equals(fields.get("category").getAsString()) || !fields.has("notes") ||
                blank(fields.get("notes").getAsString()) || blank(note.get("title").getAsString()))
            throw new IllegalArgumentException("Invalid note");
        return RecordEnvelope.seal(root, vault, epoch, UUID.randomUUID(), new UUID[0], bytes);
    }

    public RecordEnvelope saveNote(String token, String payload) throws IOException, GeneralSecurityException {
        if (payload.length() > 65536 || !StandardCharsets.UTF_8.newEncoder().canEncode(payload))
            throw new IllegalArgumentException("Invalid note");
        byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
        RecordEnvelope record;
        try {
            record = seal(token, bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
        if (!directory.mkdir() && !directory.isDirectory()) throw new IOException("Vault unavailable");
        File staged = File.createTempFile("note-", ".pending", directory);
        try {
            try (FileOutputStream out = new FileOutputStream(staged)) {
                out.write(RecordCodec.encode(record));
                out.getFD().sync();
            }
            publish(token, staged, record);
            return record;
        } finally {
            if (staged.exists() && !staged.delete()) staged.deleteOnExit();
        }
    }

    // Serialize only publication with lock. A lock during disk I/O prevents publication.
    synchronized void publish(String token, File staged, RecordEnvelope record) throws IOException {
        check(token);
        File target = new File(directory, record.revision + ".wlt1");
        if (target.exists() || !staged.renameTo(target)) throw new IOException("Cannot publish note");
    }
}
