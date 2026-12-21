package com.elviocard.security;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Byte primitives only. Keep key material on the native side. */
public final class Wlt1 {
    private Wlt1() {}

    // SHA-256 output length matches the requested key size, so expand one block.
    public static byte[] derive(byte[] input, byte[] vaultId, byte[] info)
            throws GeneralSecurityException {
        if (input.length != 32 || vaultId.length != 16 || info.length == 0)
            throw new IllegalArgumentException("Invalid derivation inputs");
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(vaultId, "HmacSHA256"));
        byte[] prk = mac.doFinal(input);
        try {
            mac.init(new SecretKeySpec(prk, "HmacSHA256"));
            mac.update(info);
            return mac.doFinal(new byte[] {1});
        } finally {
            Arrays.fill(prk, (byte) 0);
        }
    }

    public static byte[] open(byte[] key, byte[] nonce, byte[] aad, byte[] ciphertext, byte[] tag)
            throws GeneralSecurityException {
        if (key.length != 32 || nonce.length != 12 || aad.length == 0 || tag.length != 16)
            throw new IllegalArgumentException("Invalid envelope inputs");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(aad);
        byte[] sealed = Arrays.copyOf(ciphertext, ciphertext.length + tag.length);
        System.arraycopy(tag, 0, sealed, ciphertext.length, tag.length);
        return cipher.doFinal(sealed);
    }
}
