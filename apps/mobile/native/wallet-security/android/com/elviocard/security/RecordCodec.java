package com.elviocard.security;

import com.google.gson.*;
import com.google.gson.stream.JsonReader;
import java.io.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.regex.Pattern;
import org.bouncycastle.util.encoders.Base64;

/** Local records only. Never use this as authorization for remote revisions. */
public final class RecordCodec {
    private RecordCodec() {}

    private static void require(boolean valid) {
        if (!valid) throw new IllegalArgumentException("Invalid WLT1 record");
    }

    static String encode(byte[] data) {
        return Base64.toBase64String(data).replace('+', '-').replace('/', '_').replace("=", "");
    }

    static byte[] decode(JsonObject obj, String name, int max) {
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

    static JsonObject parse(byte[] bytes) {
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
        validate(bytes, false);
    }

    static void validate(byte[] bytes, boolean forWrite) {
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
            if (forWrite && !type.equals("ticket")) checkWrite(type, obj);
        } catch (UnsupportedOperationException e) {
            throw new UnsupportedOperationException("Unsupported record data");
        } catch (RuntimeException | IOException e) {
            throw new IllegalArgumentException("Invalid WLT1 payload");
        }
    }

    // Apply editor restrictions only to new revisions. Existing records must remain readable.
    private static void checkWrite(String type, JsonObject obj) {
        boolean payment = type.equals("payment_reference"), identity = type.equals("identity");
        JsonObject fields = obj.getAsJsonObject("fields");
        if (payment || identity) require(obj.getAsJsonArray("attachment_refs").size() == 0);
        if (identity && fields.has("issued_on") && fields.has("expires_on"))
            require(fields.get("issued_on").getAsString().compareTo(fields.get("expires_on").getAsString()) <= 0);
        checkText(obj.get("title").getAsString(), payment, identity);
        for (Map.Entry<String, JsonElement> entry : fields.entrySet()) {
            String name = entry.getKey();
            JsonElement value = entry.getValue();
            if ((payment && name.equals("last4")) || (identity && name.equals("identifier_last4"))) {
                require(value.getAsString().matches("[0-9]{4}"));
            } else if (value.isJsonArray()) {
                for (JsonElement item : value.getAsJsonArray()) checkText(item.getAsString(), false, false);
            } else if (value.isJsonPrimitive() && value.getAsJsonPrimitive().isString()) {
                boolean date = name.equals("issued_on") || name.equals("expires_on");
                checkText(value.getAsString(), payment, identity && !date);
            }
        }
    }

    private static final Pattern LABEL = Pattern.compile(
        "\\b(?:cvv2?|cvc2?|cid|pin|otp|security\\s*code|one[-\\s]*time\\s*(?:password|code)|" +
        "card\\s*(?:number|no)|pan)\\s*(?:is\\s*)?[:=#.-]?\\s*\\p{Nd}", Pattern.CASE_INSENSITIVE);

    private static void checkText(String text, boolean paymentLabel, boolean identityLabel) {
        require(!LABEL.matcher(text).find());
        int count = 0, total = 0;
        int[] digits = new int[19];
        for (int i = 0; i < text.length();) {
            int cp = text.codePointAt(i);
            i += Character.charCount(cp);
            int kind = Character.getType(cp);
            if (paymentLabel || identityLabel) require(!Character.isISOControl(cp));
            if (paymentLabel) require(kind != Character.LETTER_NUMBER && kind != Character.OTHER_NUMBER);
            if (Character.isDigit(cp)) {
                total++;
                require(!paymentLabel && (!identityLabel || total <= 4) && count < digits.length);
                digits[count++] = Character.digit(cp, 10);
            } else if (cp != '.' && !Character.isWhitespace(cp) && !Character.isSpaceChar(cp) &&
                    kind != Character.DASH_PUNCTUATION && kind != Character.FORMAT) {
                checkDigits(digits, count);
                count = 0;
            }
        }
        checkDigits(digits, count);
    }

    private static void checkDigits(int[] digits, int count) {
        if (count < 13) return;
        int sum = 0;
        for (int i = 0; i < count; i++) {
            int digit = digits[count - 1 - i];
            if (i % 2 == 1) digit *= 2;
            sum += digit > 9 ? digit - 9 : digit;
        }
        require(sum % 10 != 0);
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
