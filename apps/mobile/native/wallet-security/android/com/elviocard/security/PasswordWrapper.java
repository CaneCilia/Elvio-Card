package com.elviocard.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.util.encoders.Base64;

/** Fixed WLT1 password suite. Callers own and clear plaintext roots. */
public final class PasswordWrapper {
    private static final SecureRandom RANDOM = new SecureRandom();
    public final UUID vault, wrapper;
    public final long epoch;
    private final byte[] salt, nonce, ciphertext, tag;

    public PasswordWrapper(UUID vault, long epoch, UUID wrapper, byte[] salt, byte[] nonce,
                           byte[] ciphertext, byte[] tag) {
        if (salt.length != 16 || nonce.length != 12 || ciphertext.length != 32 || tag.length != 16)
            throw new IllegalArgumentException("Invalid WLT1 wrapper lengths");
        this.vault = vault;
        this.epoch = epoch;
        this.wrapper = wrapper;
        this.salt = salt.clone();
        this.nonce = nonce.clone();
        this.ciphertext = ciphertext.clone();
        this.tag = tag.clone();
    }

    public byte[] salt() { return salt.clone(); }
    public byte[] nonce() { return nonce.clone(); }
    public byte[] ciphertext() { return ciphertext.clone(); }
    public byte[] tag() { return tag.clone(); }

    public static byte[] newRoot() {
        byte[] root = new byte[32];
        RANDOM.nextBytes(root);
        return root;
    }

    private static String encode(byte[] bytes) {
        return Base64.toBase64String(bytes).replace('+', '-').replace('/', '_').replace("=", "");
    }

    // Canonical order, with only integers, UUIDs and base64url interpolated.
    private byte[] aad() {
        return ("{\"epoch\":" + epoch + ",\"kdf\":{\"algorithm\":\"argon2id\",\"iterations\":3," +
                "\"lanes\":4,\"length\":32,\"memory_kib\":65536,\"salt\":\"" + encode(salt) +
                "\",\"version\":19},\"nonce\":\"" + encode(nonce) +
                "\",\"suite\":\"WLT1-A256GCM-HKDF-SHA256\",\"v\":1,\"vault_id\":\"" + vault +
                "\",\"wrapper_id\":\"" + wrapper + "\",\"wrapper_type\":\"password\"}")
                .getBytes(StandardCharsets.UTF_8);
    }

    private byte[] key(String password) throws GeneralSecurityException {
        PasswordWrappingKey.Profile profile =
                new PasswordWrappingKey.Profile("argon2id", 19, 65536, 3, 4, 32, salt);
        return PasswordWrappingKey.derive(password, profile, vault, epoch, wrapper);
    }

    public static PasswordWrapper wrap(byte[] root, String password, UUID vault, long epoch)
            throws GeneralSecurityException {
        if (root.length != 32) throw new IllegalArgumentException("Invalid root length");
        byte[] nonce = new byte[12];
        RANDOM.nextBytes(nonce);
        PasswordWrapper result = new PasswordWrapper(vault, epoch, UUID.randomUUID(),
                PasswordWrappingKey.newSalt(), nonce, new byte[32], new byte[16]);
        byte[] key = result.key(password);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            cipher.updateAAD(result.aad());
            byte[] sealed = cipher.doFinal(root);
            System.arraycopy(sealed, 0, result.ciphertext, 0, 32);
            System.arraycopy(sealed, 32, result.tag, 0, 16);
            return result;
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    public byte[] unwrap(String password) throws GeneralSecurityException {
        byte[] key = key(password);
        try {
            return Wlt1.open(key, nonce, aad(), ciphertext, tag);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }
}
