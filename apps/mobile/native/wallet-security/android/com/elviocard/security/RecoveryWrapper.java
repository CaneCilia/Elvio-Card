package com.elviocard.security;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.util.encoders.Base64;

/** Fixed WLT1 raw-secret profile. The caller owns the returned secret and recovered root. */
public final class RecoveryWrapper {
    private static final SecureRandom RANDOM = new SecureRandom();
    public final UUID vault, wrapper;
    public final long epoch;
    private final byte[] nonce, ciphertext, tag;

    public RecoveryWrapper(UUID vault, long epoch, UUID wrapper, byte[] nonce, byte[] ciphertext, byte[] tag) {
        UUID zero = new UUID(0, 0);
        if (zero.equals(vault) || zero.equals(wrapper) || epoch < 1 || epoch > 9007199254740991L ||
                nonce.length != 12 || ciphertext.length != 32 || tag.length != 16)
            throw new IllegalArgumentException("Invalid recovery parameters");
        this.vault = vault;
        this.epoch = epoch;
        this.wrapper = wrapper;
        this.nonce = nonce.clone();
        this.ciphertext = ciphertext.clone();
        this.tag = tag.clone();
    }

    public byte[] nonce() { return nonce.clone(); }
    public byte[] ciphertext() { return ciphertext.clone(); }
    public byte[] tag() { return tag.clone(); }

    public static byte[] newSecret() {
        byte[] secret = new byte[32];
        RANDOM.nextBytes(secret);
        return secret;
    }

    private byte[] derive(byte[] secret) throws GeneralSecurityException {
        byte[] salt = ByteBuffer.allocate(16).putLong(vault.getMostSignificantBits())
                .putLong(vault.getLeastSignificantBits()).array();
        String info = "[\"Wallet/WLT1/wrap/recovery\"," + epoch + ",\"" + wrapper + "\"]";
        return Wlt1.derive(secret, salt, info.getBytes(StandardCharsets.UTF_8));
    }

    private byte[] aad() {
        String iv = Base64.toBase64String(nonce).replace('+', '-').replace('/', '_');
        return ("{\"epoch\":" + epoch + ",\"kdf\":{\"algorithm\":\"raw\"},\"nonce\":\"" + iv +
                "\",\"suite\":\"WLT1-A256GCM-HKDF-SHA256\",\"v\":1,\"vault_id\":\"" + vault +
                "\",\"wrapper_id\":\"" + wrapper + "\",\"wrapper_type\":\"recovery\"}")
                .getBytes(StandardCharsets.UTF_8);
    }

    public static RecoveryWrapper wrap(byte[] root, byte[] secret, UUID vault, long epoch)
            throws GeneralSecurityException {
        if (root.length != 32 || MessageDigest.isEqual(root, secret))
            throw new IllegalArgumentException("Independent root and secret required");
        byte[] iv = new byte[12];
        RANDOM.nextBytes(iv);
        RecoveryWrapper result = new RecoveryWrapper(vault, epoch, UUID.randomUUID(), iv,
                new byte[32], new byte[16]);
        byte[] key = result.derive(secret);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            cipher.updateAAD(result.aad());
            byte[] sealed = cipher.doFinal(root);
            System.arraycopy(sealed, 0, result.ciphertext, 0, 32);
            System.arraycopy(sealed, 32, result.tag, 0, 16);
            return result;
        } finally { Arrays.fill(key, (byte) 0); }
    }

    public byte[] unwrap(byte[] secret, UUID expectedVault, long expectedEpoch) throws GeneralSecurityException {
        if (!vault.equals(expectedVault) || epoch != expectedEpoch)
            throw new IllegalArgumentException("Unexpected recovery identity");
        byte[] key = derive(secret);
        try { return Wlt1.open(key, nonce, aad(), ciphertext, tag); }
        finally { Arrays.fill(key, (byte) 0); }
    }
}
