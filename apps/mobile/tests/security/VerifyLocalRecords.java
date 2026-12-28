package com.elviocard.security;

import java.util.*;
import com.google.gson.*;
import static java.nio.charset.StandardCharsets.UTF_8;

public final class VerifyLocalRecords implements LocalRecords.Storage {
    private final Map<String, byte[]> rows = new LinkedHashMap<>();
    private final Map<String, String> revisions = new HashMap<>();
    public List<byte[]> list() {
        List<byte[]> out = new ArrayList<>();
        rows.forEach((id, wire) -> { if (!id.equals("header")) out.add(wire); });
        return out;
    }
    public byte[] read(String id) { return rows.get(id); }
    public void write(String id, String old, String revision, byte[] wire) {
        if (!Objects.equals(old, revisions.get(id))) throw new IllegalStateException();
        if (wire == null) { rows.remove(id); revisions.remove(id); }
        else { rows.put(id, wire); revisions.put(id, revision); }
    }
    interface Action { void run() throws Exception; }
    static void reject(Action action) throws Exception {
        try { action.run(); }
        catch (Exception expected) { return; }
        throw new AssertionError("Unexpected acceptance");
    }
    public static void main(String[] args) throws Exception {
        String pass = "Fictional storage test only!";
        UUID vault = UUID.randomUUID();
        VerifyLocalRecords db = new VerifyLocalRecords();
        String[] types = {"credential","identity","payment_reference","document"};
        String[] fields = {
            "{\"password\":\"Private\",\"service\":\"Demo\",\"username\":\"Private\"}",
            "{\"document_type\":\"Demo\",\"holder\":\"Private\",\"identifier_last4\":\"0001\",\"issuer\":\"Office\"}",
            "{\"expiry_month\":2,\"expiry_year\":2031,\"issuer\":\"Demo\",\"last4\":\"0001\"}",
            "{\"category\":\"Note\",\"notes\":\"Private\"}"
        };
        try (LocalRecords store = new LocalRecords(db, vault, pass, true)) {
            for (int i = 0; i < types.length; i++) {
                fields[i] = "{\"archived\":false,\"attachment_refs\":[],\"fields\":" + fields[i] +
                    ",\"payload_schema\":1,\"record_type\":\"" + types[i] + "\",\"title\":\"Demo\"}";
                store.execute("save","","","",fields[i]);
            }
            for (byte[] wire : db.list()) if (new String(wire, UTF_8).contains("Demo"))
                throw new AssertionError();
            reject(() -> store.execute("save","","","",fields[2].replace("0001", "12345")));
            reject(() -> store.execute("save","","","",fields[3].replace("Private", "PIN: 1234")));
        }
        reject(() -> new LocalRecords(db, vault, "wrong", false));
        try (LocalRecords store = new LocalRecords(db, vault, pass, false)) {
            String list = store.execute("list","","","","");
            if (list.contains("Private") || list.contains("0001")) throw new AssertionError();
            JsonArray rows = JsonParser.parseString(list).getAsJsonArray();
            if (rows.size() != 4) throw new AssertionError();
            int i = 0;
            for (JsonElement element : rows) {
                JsonObject row = element.getAsJsonObject();
                String id = row.get("id").getAsString(), rev = row.get("revision").getAsString();
                String payload = fields[i++];
                if (!payload.equals(store.execute("read",id,rev,pass,""))) throw new AssertionError();
                if (i == 1) {
                    reject(() -> store.execute("read",id,rev,"bad",""));
                    reject(() -> store.execute("save",id,rev,pass,fields[2]));
                }
                store.execute("save",id,rev,pass,payload.replace("Demo","Updated"));
                if (i == 1) reject(() -> store.execute("delete",id,rev,pass,""));
                if (!store.execute("list","","","","").contains("Updated")) throw new AssertionError();
                store.execute("delete",id,db.revisions.get(id),pass,"");
            }
            if (db.rows.size() != 1) throw new AssertionError();
            store.close();
            reject(() -> store.execute("list","","","",""));
        }
        System.out.println("PASS: JVM four-type encrypted CRUD, reauthentication, revisions, list exclusions and lock");
    }
}