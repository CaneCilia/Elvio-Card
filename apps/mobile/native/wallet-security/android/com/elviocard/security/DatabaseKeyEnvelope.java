package com.elviocard.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Device-local database key only. Never use this wrapper for a vault root. */
final class DatabaseKeyEnvelope {
    private DatabaseKeyEnvelope() {}

    private static byte[] context(UUID vault) {
        if (vault.equals(new UUID(0, 0))) throw new IllegalArgumentException("Missing vault ID");
        return ("ElvioCard/local/database/v1/" + vault).getBytes(StandardCharsets.US_ASCII);
    }

    static byte[] create(UUID vault, SecretKey deviceKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, deviceKey);
        cipher.updateAAD(context(vault));
        byte[] iv = cipher.getIV();
        if (iv.length != 12) throw new GeneralSecurityException("Unexpected nonce length");
        byte[] key = new byte[32];
        try {
            new SecureRandom().nextBytes(key);
            byte[] result = Arrays.copyOf(iv, 60);
            if (cipher.doFinal(key, 0, key.length, result, 12) != 48)
                throw new GeneralSecurityException("Unexpected sealed key length");
            return result;
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    static byte[] open(UUID vault, SecretKey deviceKey, byte[] sealed) throws GeneralSecurityException {
        if (sealed.length != 60) throw new GeneralSecurityException("Invalid sealed key length");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, deviceKey, new GCMParameterSpec(128, sealed, 0, 12));
        cipher.updateAAD(context(vault));
        return cipher.doFinal(sealed, 12, 48);
    }
}
