package com.elviocard.security;

import com.google.gson.*;
import java.util.*;
import java.security.MessageDigest;
import static java.nio.charset.StandardCharsets.UTF_8;

/** Local-only, single-owner store. The adapter must use a device-keyed SQLCipher database. */
public final class LocalRecords implements AutoCloseable {
    public interface Storage {
        List<byte[]> list();
        byte[] read(String id);
        // null data deletes. A null previous revision inserts. Compare and write atomically.
        void write(String id, String previous, String revision, byte[] data);
    }
    private final UUID vault;
    private final Storage db;
    private final PasswordWrapper wrapper;
    private final byte[] root;
    private boolean closed;

    public LocalRecords(Storage db, UUID vault, String password, boolean create) throws Exception {
        this.vault = vault;
        this.db = db;
        if (create) {
            if (password.codePointCount(0, password.length()) < 15) throw new IllegalArgumentException();
            root = PasswordWrapper.newRoot();
            try {
                wrapper = PasswordWrapper.wrap(root, password, vault, 1);
                db.write("header", null, wrapper.wrapper.toString(), PasswordWrapperCodec.encode(wrapper));
            } catch (Exception e) {
                close();
                throw e;
            }
        } else {
            byte[] wire = db.read("header");
            UUID id = UUID.fromString(RecordCodec.parse(wire).get("wrapper_id").getAsString());
            wrapper = PasswordWrapperCodec.decode(wire, vault, 1, id);
            root = wrapper.unwrap(password);
        }
    }

    private void authenticate(String password) throws Exception {
        byte[] candidate = wrapper.unwrap(password);
        try {
            if (!MessageDigest.isEqual(root, candidate)) throw new IllegalArgumentException();
        } finally { Arrays.fill(candidate, (byte) 0); }
    }

    private static String value(JsonObject obj, String name) {
        String s = obj.get(name).getAsString();
        if (s.trim().isEmpty()) throw new IllegalArgumentException();
        return s;
    }

    private static String kind(JsonObject obj) {
        String type = value(obj, "record_type");
        JsonObject f = obj.getAsJsonObject("fields");
        String title;
        if (obj.get("archived").getAsBoolean() || obj.getAsJsonArray("attachment_refs").size() != 0)
            throw new IllegalArgumentException();
        switch (type) {
            case "document":
                if (!"Note".equals(value(f, "category"))) throw new IllegalArgumentException();
                value(f, "notes");
                title = value(obj, "title");
                break;
            case "credential":
                title = value(f, "service");
                value(f, "username");
                value(f, "password");
                if (f.size() != 3) throw new IllegalArgumentException();
                break;
            case "identity":
                title = value(f, "document_type");
                value(f, "issuer");
                value(f, "holder");
                break;
            case "payment_reference":
                value(f, "issuer");
                if (f.has("network") || f.has("cardholder_name")) throw new IllegalArgumentException();
                title = value(f, f.has("nickname") ? "nickname" : "issuer");
                break;
            default: throw new IllegalArgumentException();
        }
        if (!title.equals(value(obj, "title"))) throw new IllegalArgumentException();
        return type;
    }

    private JsonObject open(byte[] wire, UUID id, UUID revision) throws Exception {
        byte[] plain = RecordCodec.open(wire, root, vault, 1, id, revision);
        try { return RecordCodec.parse(plain); }
        finally { Arrays.fill(plain, (byte) 0); }
    }

    // The adapter checks the session generation again inside the transaction before commit.
    public synchronized String execute(String op, String id, String revision, String password, String payload)
            throws Exception {
        if (closed) throw new IllegalStateException();
        if ("list".equals(op)) {
            JsonArray rows = new JsonArray();
            for (byte[] wire : db.list()) {
                JsonObject envelope = RecordCodec.parse(wire);
                UUID object = UUID.fromString(value(envelope, "object_id"));
                UUID rev = UUID.fromString(value(envelope, "revision_id"));
                JsonObject data = open(wire, object, rev);
                JsonObject row = new JsonObject();
                row.addProperty("id", object.toString());
                row.addProperty("revision", rev.toString());
                row.addProperty("type", kind(data));
                row.addProperty("title", value(data, "title"));
                rows.add(row);
            }
            return rows.toString();
        }
        UUID object = id.isEmpty() ? UUID.randomUUID() : UUID.fromString(id);
        UUID[] parents = new UUID[0];
        String oldType = null;
        if (!id.isEmpty()) {
            UUID rev = UUID.fromString(revision);
            authenticate(password);
            JsonObject current = open(db.read(id), object, rev);
            oldType = kind(current);
            if ("read".equals(op)) return current.toString();
            if ("delete".equals(op)) {
                db.write(id, revision, null, null);
                return "null";
            }
            parents = new UUID[]{rev};
        } else if (!revision.isEmpty()) throw new IllegalArgumentException();
        if (!"save".equals(op) || payload.length() > 65536 || !UTF_8.newEncoder().canEncode(payload))
            throw new IllegalArgumentException();
        byte[] bytes = payload.getBytes(UTF_8);
        try {
            RecordEnvelope record = RecordEnvelope.seal(root, vault, 1, object, parents, bytes);
            String type = kind(RecordCodec.parse(bytes));
            if (oldType != null && !oldType.equals(type)) throw new IllegalArgumentException();
            db.write(object.toString(), oldType == null ? null : revision, record.revision.toString(),
                RecordCodec.encode(record));
            return "null";
        } finally { Arrays.fill(bytes, (byte) 0); }
    }

    @Override public synchronized void close() {
        closed = true;
        Arrays.fill(root, (byte) 0);
    }
}