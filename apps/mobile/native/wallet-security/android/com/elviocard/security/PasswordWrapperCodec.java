package com.elviocard.security;

import com.google.gson.JsonObject;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.UUID;

public final class PasswordWrapperCodec {
    private PasswordWrapperCodec() {}

    public static byte[] encode(PasswordWrapper w) {
        if (w.vault.version() != 4 || w.vault.variant() != 2 || w.wrapper.version() != 4 ||
                w.wrapper.variant() != 2 || w.epoch < 1 || w.epoch > 9007199254740991L)
            throw new IllegalArgumentException("Invalid wrapper identity");
        JsonObject profile = new JsonObject();
        profile.addProperty("algorithm", "argon2id");
        profile.addProperty("iterations", 3);
        profile.addProperty("lanes", 4);
        profile.addProperty("length", 32);
        profile.addProperty("memory_kib", 65536);
        profile.addProperty("salt", RecordCodec.encode(w.salt()));
        profile.addProperty("version", 19);
        JsonObject obj = new JsonObject();
        obj.addProperty("ciphertext", RecordCodec.encode(w.ciphertext()));
        obj.addProperty("epoch", w.epoch);
        obj.add("kdf", profile);
        obj.addProperty("nonce", RecordCodec.encode(w.nonce()));
        obj.addProperty("suite", "WLT1-A256GCM-HKDF-SHA256");
        obj.addProperty("tag", RecordCodec.encode(w.tag()));
        obj.addProperty("v", 1);
        obj.addProperty("vault_id", w.vault.toString());
        obj.addProperty("wrapper_id", w.wrapper.toString());
        obj.addProperty("wrapper_type", "password");
        return obj.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static PasswordWrapper decode(byte[] wire, UUID vault, long epoch, UUID wrapper) {
        if (wire.length > 1024) throw new IllegalArgumentException("Oversized wrapper");
        try {
            JsonObject obj = RecordCodec.parse(wire);
            PasswordWrapper value = new PasswordWrapper(vault, epoch, wrapper,
                    RecordCodec.decode(obj.getAsJsonObject("kdf"), "salt", 22),
                    RecordCodec.decode(obj, "nonce", 16), RecordCodec.decode(obj, "ciphertext", 43),
                    RecordCodec.decode(obj, "tag", 22));
            // Reject noncanonical encodings, altered profile fields and unexpected IDs before Argon2.
            if (!Arrays.equals(wire, encode(value))) throw new IllegalArgumentException();
            return value;
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("Invalid WLT1 password wrapper");
        }
    }

    // The checkpoint IDs and digest must come from independently trusted state.
    public static byte[] recover(byte[] wire, String password, UUID wrapper, UUID vault, long epoch,
                                 UUID object, UUID revision, byte[] digest, byte[] record)
            throws GeneralSecurityException {
        PasswordWrapper value = decode(wire, vault, epoch, wrapper);
        if (record.length == 0 || record.length > 1400000 || digest.length != 32)
            throw new IllegalArgumentException("Invalid checkpoint");
        byte[] snapshot = record.clone();
        if (!MessageDigest.isEqual(digest, MessageDigest.getInstance("SHA-256").digest(snapshot)))
            throw new IllegalArgumentException("Unexpected checkpoint record");
        byte[] root = value.unwrap(password);
        boolean verified = false;
        try {
            byte[] plain = RecordCodec.open(snapshot, root, vault, epoch, object, revision);
            Arrays.fill(plain, (byte) 0);
            verified = true;
            return root;
        } finally {
            if (!verified) Arrays.fill(root, (byte) 0);
        }
    }
}
