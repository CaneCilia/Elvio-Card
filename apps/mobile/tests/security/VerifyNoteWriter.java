package com.elviocard.security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;

public final class VerifyNoteWriter {
    interface Action { void run() throws Exception; }
    static void reject(Action action) throws Exception {
        try { action.run(); }
        catch (IllegalStateException | IllegalArgumentException expected) { return; }
        throw new AssertionError("Unexpected note acceptance");
    }

    public static void check(String fixture, byte[] root, UUID vault) throws Exception {
        String note = new String(Base64.getUrlDecoder().decode(fixture.split(":", 2)[1]), StandardCharsets.UTF_8);
        Path base = Files.createTempDirectory("elvio-notes-");
        Path dir = base.resolve(vault.toString());
        try (NoteWriter writer = new NoteWriter(base.toFile(), vault, 1, root)) {
            String token = writer.handle();
            reject(() -> writer.saveNote("stale", note));
            reject(() -> writer.saveNote(token, note.replace("Fictional", "  ")));
            reject(() -> writer.saveNote(token, note.replace("Fictional", "4111-1111-1111-1111")));
            reject(() -> writer.saveNote(token, note.replace("Note", "Other")));
            reject(() -> writer.saveNote(token, note.replace("Example", " ")));
            if (Files.exists(dir)) throw new AssertionError("Rejected note reached disk");
            RecordEnvelope record = writer.saveNote(token, note);
            Path file = dir.resolve(record.revision + ".wlt1");
            byte[] wire = Files.readAllBytes(file);
            if (new String(wire, StandardCharsets.UTF_8).contains("Fictional") ||
                    !Arrays.equals(note.getBytes(StandardCharsets.UTF_8),
                        RecordCodec.open(wire, root, vault, 1, record.object, record.revision)))
                throw new AssertionError("Stored note mismatch");
            RecordEnvelope next = writer.saveNote(token, note);
            if (next.object.equals(record.object) || next.revision.equals(record.revision))
                throw new AssertionError("Reused record identifier");
            reject(() -> writer.lock("stale"));
            writer.lock(token);
            writer.lock(token);
            reject(() -> writer.saveNote(token, note));
            Path staged = Files.createTempFile(dir, "late", ".pending");
            Files.delete(file);
            reject(() -> writer.publish(token, staged.toFile(), record));
            if (Files.exists(file)) throw new AssertionError("Published after lock");
            try (NoteWriter reopened = new NoteWriter(base.toFile(), vault, 1, root)) {
                reject(() -> reopened.saveNote(token, note));
            }
        } finally {
            if (Files.isDirectory(dir)) {
                try (var files = Files.list(dir)) {
                    for (Path file : files.toList()) Files.delete(file);
                }
                Files.delete(dir);
            }
            Files.delete(base);
        }
        System.out.println("PASS: encrypted note persistence and session lock");
    }
}
