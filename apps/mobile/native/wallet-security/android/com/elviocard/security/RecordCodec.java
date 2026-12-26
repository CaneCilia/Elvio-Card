package com.elviocard.security;

import com.google.gson.*;
import com.google.gson.stream.JsonReader;
import java.io.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.text.SimpleDateFormat;
import java.util.*;
import org.bouncycastle.util.encoders.Base64;

/** Local records only. Never use this as authorization for remote revisions. */
public final class RecordCodec {
    private RecordCodec() {}

    private static void require(boolean valid) {
        if (!valid) throw new IllegalArgumentException("Invalid WLT1 record");
    }

    private static String encode(byte[] data) {
        return Base64.toBase64String(data).replace('+', '-').replace('/', '_').replace("=", "");
    }

    private static byte[] decode(JsonObject obj, String name, int max) {
        String text = obj.get(name).getAsString();
        require(text.length() <= max && text.matches("[a-zA-Z0-9_-]+"));
        String padded = text.replace('-', '+').replace('_', '/');
        while (padded.length() % 4 != 0) padded += "=";
        return Base64.decode(padded);
    }

    public static byte[] encode(RecordEnvelope r) {
        JsonObject o = new JsonObject();
        o.add("chunk_count", JsonNull.INSTANCE);
        o.add("chunk_index", JsonNull.INSTANCE);
        o.addProperty("ciphertext", encode(r.ciphertext()));
        o.addProperty("epoch", r.epoch);
        o.addProperty("kind", "record");
        o.addProperty("nonce", encode(r.nonce()));
        o.addProperty("object_id", r.object.toString());
        JsonArray parents = new JsonArray();
        for (UUID p : r.parents()) parents.add(p.toString());
        o.add("parent_ids", parents);
        o.addProperty("revision_id", r.revision.toString());
        o.addProperty("suite", "WLT1-A256GCM-HKDF-SHA256");
        o.addProperty("tag", encode(r.tag()));
        o.addProperty("v", 1);
        o.addProperty("vault_id", r.vault.toString());
        return o.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static JsonObject parse(byte[] bytes) {
        JsonReader reader = new JsonReader(new StringReader(new String(bytes, StandardCharsets.UTF_8)));
        reader.setStrictness(Strictness.STRICT);
        reader.setNestingLimit(8);
        return JsonParser.parseReader(reader).getAsJsonObject();
    }

    public static byte[] open(byte[] wire, byte[] root, UUID vault, long epoch, UUID object, UUID revision)
            throws GeneralSecurityException {
        RecordEnvelope result;
        try {
            require(wire.length <= 1400000);
            JsonObject o = parse(wire);
            JsonArray ids = o.getAsJsonArray("parent_ids");
            require(ids.size() <= 2);
            UUID[] parents = new UUID[ids.size()];
            for (int i = 0; i < ids.size(); i++) parents[i] = UUID.fromString(ids.get(i).getAsString());
            result = new RecordEnvelope(vault, epoch, object, revision, parents,
                    decode(o, "nonce", 16), decode(o, "ciphertext", 1398102), decode(o, "tag", 22));
            // Rebuild with trusted identity and fixed header constants before decryption.
            require(Arrays.equals(wire, encode(result)));
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("Invalid WLT1 envelope");
        }
        return result.open(root);
    }

    static void validate(byte[] bytes) {
        try {
            JsonObject obj = parse(bytes);
            String version = obj.get("payload_schema").toString();
            if (version.matches("[1-9][0-9]{0,15}") && Long.parseLong(version) > 1 &&
                    Long.parseLong(version) <= 9007199254740991L)
                throw new UnsupportedOperationException("Preserve the encrypted revision");
            require(obj.get("record_type").isJsonPrimitive());
            String type = obj.get("record_type").getAsString();
            require(Arrays.asList("credential", "payment_reference", "ticket", "identity", "document").contains(type));
            String file = "/" + type.replace('_', '-') + ".schema.json";
            try (InputStream in = RecordCodec.class.getResourceAsStream(file)) {
                JsonObject schema = JsonParser.parseReader(new InputStreamReader(in, StandardCharsets.UTF_8)).getAsJsonObject();
                check(obj, schema);
            }
            require(Arrays.equals(bytes, canonical(obj).getBytes(StandardCharsets.UTF_8)));
        } catch (UnsupportedOperationException e) {
            throw new UnsupportedOperationException("Unsupported record data");
        } catch (RuntimeException | IOException e) {
            throw new IllegalArgumentException("Invalid WLT1 payload");
        }
    }

    private static String canonical(JsonElement v) {
        if (v.isJsonObject()) {
            JsonObject obj = v.getAsJsonObject();
            List<String> fields = new ArrayList<>();
            for (String key : new TreeSet<>(obj.keySet()))
                fields.add("\"" + key + "\":" + canonical(obj.get(key)));
            return "{" + join(fields) + "}";
        }
        if (v.isJsonArray()) {
            List<String> items = new ArrayList<>();
            for (JsonElement item : v.getAsJsonArray()) items.add(canonical(item));
            return "[" + join(items) + "]";
        }
        if (!v.getAsJsonPrimitive().isString()) return v.toString();
        String s = v.getAsString();
        require(StandardCharsets.UTF_8.newEncoder().canEncode(s));
        StringBuilder result = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            int index = "\"\\\b\t\n\f\r".indexOf(c);
            if (index >= 0) result.append('\\').append("\"\\btnfr".charAt(index));
            else if (c < 32) result.append(String.format(Locale.ROOT, "\\u%04x", (int)c));
            else result.append(c);
        }
        return result.append('"').toString();
    }

    private static String join(List<String> parts) {
        StringBuilder text = new StringBuilder();
        for (String part : parts) {
            if (text.length() > 0) text.append(',');
            text.append(part);
        }
        return text.toString();
    }

    // Only the five bundled record schemas are supported.
    private static void check(JsonElement v, JsonObject rule) {
        if (rule.has("const")) { require(v.toString().equals(rule.get("const").toString())); return; }
        if (rule.has("enum")) { require(rule.getAsJsonArray("enum").contains(v)); return; }
        switch (rule.get("type").getAsString()) {
            case "object":
                JsonObject obj = v.getAsJsonObject();
                for (JsonElement name : rule.getAsJsonArray("required")) require(obj.has(name.getAsString()));
                JsonObject props = rule.getAsJsonObject("properties");
                for (String key : obj.keySet()) {
                    require(props.has(key));
                    check(obj.get(key), props.getAsJsonObject(key));
                }
                break;
            case "array":
                JsonArray list = v.getAsJsonArray();
                require(list.size() >= rule.get("minItems").getAsInt() && list.size() <= rule.get("maxItems").getAsInt());
                Set<JsonElement> seen = new HashSet<>();
                for (JsonElement item : list) {
                    check(item, rule.getAsJsonObject("items"));
                    require(seen.add(item));
                }
                break;
            case "boolean": require(v.getAsJsonPrimitive().isBoolean()); break;
            case "integer":
                require(v.toString().matches("[1-9][0-9]{0,3}") && v.getAsInt() >= rule.get("minimum").getAsInt()
                        && v.getAsInt() <= rule.get("maximum").getAsInt());
                break;
            case "string":
                require(v.getAsJsonPrimitive().isString());
                String s = v.getAsString();
                int count = s.codePointCount(0, s.length());
                require(count >= rule.get("minLength").getAsInt() && count <= rule.get("maxLength").getAsInt());
                if (rule.has("pattern")) require(s.matches(rule.get("pattern").getAsString()));
                if (rule.has("format")) format(s, rule.get("format").getAsString());
                break;
            default: require(false);
        }
    }

    private static void format(String s, String kind) {
        if (kind.equals("uri")) { require(URI.create(s).isAbsolute()); return; }
        String time = kind.equals("date-time")
                ? "[Tt]([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\\.[0-9]+)?([Zz]|[+-]([01][0-9]|2[0-3]):[0-5][0-9])" : "";
        require(s.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}" + time));
        SimpleDateFormat date = new SimpleDateFormat("yyyy-MM-dd", Locale.ROOT);
        date.setTimeZone(TimeZone.getTimeZone("UTC"));
        date.setLenient(false);
        require(date.parse(s, new java.text.ParsePosition(0)) != null);
    }
}
