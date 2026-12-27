package com.elviocard.security;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

public final class VerifyDatabaseKey {
    private static void reject(UUID id, SecretKey key, byte[] sealed) throws Exception {
        try {
            DatabaseKeyEnvelope.open(id, key, sealed);
            throw new AssertionError("Invalid database key accepted");
        } catch (GeneralSecurityException expected) {}
    }

    public static void main(String[] args) throws Exception {
        UUID vault = UUID.randomUUID();
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        SecretKey key = generator.generateKey();
        byte[] sealed = DatabaseKeyEnvelope.create(vault, key);
        byte[] second = DatabaseKeyEnvelope.create(vault, key);
        byte[] first = DatabaseKeyEnvelope.open(vault, key, sealed);
        if (first.length != 32 || !Arrays.equals(first, DatabaseKeyEnvelope.open(vault, key, sealed))
                || Arrays.equals(first, DatabaseKeyEnvelope.open(vault, key, second)))
            throw new AssertionError("Database key round trip or freshness failed");
        reject(UUID.randomUUID(), key, sealed);
        reject(vault, generator.generateKey(), sealed);
        reject(vault, key, Arrays.copyOf(sealed, 59));
        for (int i = 0; i < sealed.length; i++) {
            sealed[i] ^= 1;
            reject(vault, key, sealed);
            sealed[i] ^= 1;
        }
        System.out.println("PASS: JVM database key binding, freshness and tamper checks (software provider)");
    }
}
