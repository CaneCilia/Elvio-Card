package com.elviocard.security;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.util.encoders.Base64;

/** Fixed WLT1 V1 record. Input payloads must already be canonical. */
public final class RecordEnvelope {
    public final UUID vault, object, revision;
    public final long epoch;
    private final UUID[] parents;
    private final byte[] nonce, ciphertext, tag;

    private static boolean valid(UUID id) {
        return id.version() == 4 && id.variant() == 2;
    }

    public RecordEnvelope(UUID vault, long epoch, UUID object, UUID revision, UUID[] parents,
                          byte[] nonce, byte[] ciphertext, byte[] tag) {
        if (!valid(vault) || !valid(object) || !valid(revision) || epoch < 1 ||
                epoch > 9007199254740991L || parents.length > 2 || nonce.length != 12 ||
                tag.length != 16 || ciphertext.length < 1 || ciphertext.length > 1048576)
            throw new IllegalArgumentException("Invalid record");
        this.parents = parents.clone();
        String previous = "";
        for (UUID parent : this.parents) {
            if (!valid(parent) || parent.equals(revision) || previous.compareTo(parent.toString()) >= 0)
                throw new IllegalArgumentException("Invalid record parents");
            previous = parent.toString();
        }
        this.vault = vault;
        this.epoch = epoch;
        this.object = object;
        this.revision = revision;
        this.nonce = nonce.clone();
        this.ciphertext = ciphertext.clone();
        this.tag = tag.clone();
    }

    public UUID[] parents() { return parents.clone(); }
    public byte[] nonce() { return nonce.clone(); }
    public byte[] ciphertext() { return ciphertext.clone(); }
    public byte[] tag() { return tag.clone(); }

    private byte[] key(byte[] root) throws GeneralSecurityException {
        byte[] salt = ByteBuffer.allocate(16).putLong(vault.getMostSignificantBits())
                .putLong(vault.getLeastSignificantBits()).array();
        String info = "[\"Wallet/WLT1/payload\",\"record\"," + epoch + ",\"" +
                object + "\",\"" + revision + "\",null]";
        return Wlt1.derive(root, salt, info.getBytes(StandardCharsets.UTF_8));
    }

    private byte[] aad() {
        StringBuilder ids = new StringBuilder();
        for (UUID parent : parents) {
            if (ids.length() > 0) ids.append(',');
            ids.append('"').append(parent).append('"');
        }
        String encoded = Base64.toBase64String(nonce).replace('+', '-').replace('/', '_');
        return ("{\"chunk_count\":null,\"chunk_index\":null,\"epoch\":" + epoch +
                ",\"kind\":\"record\",\"nonce\":\"" + encoded + "\",\"object_id\":\"" + object +
                "\",\"parent_ids\":[" + ids + "],\"revision_id\":\"" + revision +
                "\",\"suite\":\"WLT1-A256GCM-HKDF-SHA256\",\"v\":1,\"vault_id\":\"" + vault + "\"}")
                .getBytes(StandardCharsets.UTF_8);
    }

    public static RecordEnvelope seal(byte[] root, UUID vault, long epoch, UUID object,
                                      UUID[] parents, byte[] payload) throws GeneralSecurityException {
        if (payload.length < 1 || payload.length > 1048576)
            throw new IllegalArgumentException("Invalid payload length");
        // Validate and encrypt the same snapshot even when callers reuse their input buffer.
        byte[] snapshot = payload.clone();
        try {
            RecordCodec.validate(snapshot, true);
            return sealValidated(root, vault, epoch, object, parents, snapshot);
        } finally {
            Arrays.fill(snapshot, (byte) 0);
        }
    }

    private static RecordEnvelope sealValidated(byte[] root, UUID vault, long epoch, UUID object,
                                                 UUID[] parents, byte[] payload) throws GeneralSecurityException {
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        RecordEnvelope result = new RecordEnvelope(vault, epoch, object, UUID.randomUUID(),
                parents, nonce, new byte[payload.length], new byte[16]);
        byte[] key = result.key(root);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            cipher.updateAAD(result.aad());
            byte[] sealed = cipher.doFinal(payload);
            System.arraycopy(sealed, 0, result.ciphertext, 0, payload.length);
            System.arraycopy(sealed, payload.length, result.tag, 0, 16);
            return result;
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    public byte[] open(byte[] root) throws GeneralSecurityException {
        byte[] key = key(root);
        try {
            byte[] bytes = Wlt1.open(key, nonce, aad(), ciphertext, tag);
            try {
                RecordCodec.validate(bytes);
                return bytes;
            } catch (RuntimeException e) {
                Arrays.fill(bytes, (byte) 0);
                throw e;
            }
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }
}
