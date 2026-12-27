package com.elviocard.security;

import java.security.GeneralSecurityException;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

public final class VerifyDatabaseKey {
    private interface Attempt { void run() throws Exception; }

    private static void expectFailure(Attempt attempt) throws Exception {
        try {
            attempt.run();
            throw new AssertionError("Invalid storage operation succeeded");
        } catch (IOException | GeneralSecurityException expected) {}
    }

    private static void storage(UUID vault, SecretKey key, SecretKey wrong) throws Exception {
        Path dir = Files.createTempDirectory("elvio-database-key-");
        File parent = dir.toFile();
        DatabaseKeyStore.Publisher link = (from, to) -> Files.createLink(to.toPath(), from.toPath());
        try {
            expectFailure(() -> DatabaseKeyStore.create(null, vault, key, link));
            expectFailure(() -> DatabaseKeyStore.open(parent, vault, key));
            expectFailure(() -> DatabaseKeyStore.create(parent, vault, key, (from, to) -> {
                throw new IOException("Interrupted before publication");
            }));
            if (parent.list().length != 0) throw new AssertionError("Abandoned staging file");
            // A second enrollment wins between the initial existence check and publication.
            expectFailure(() -> DatabaseKeyStore.create(parent, vault, wrong, (from, to) -> {
                try {
                    DatabaseKeyStore.create(parent, vault, key, link);
                } catch (IOException | GeneralSecurityException failure) {
                    throw new AssertionError("Winning enrollment failed", failure);
                }
                link.link(from, to);
            }));
            if (parent.list().length != 1) throw new AssertionError("Expected one published key");
            Path file = parent.listFiles()[0].toPath();
            byte[] original = Files.readAllBytes(file);
            byte[] opened = DatabaseKeyStore.open(parent, vault, key);
            expectFailure(() -> DatabaseKeyStore.create(parent, vault, key, link));
            expectFailure(() -> DatabaseKeyStore.open(parent, vault, wrong));
            if (original.length != 60 || !Arrays.equals(original, Files.readAllBytes(file)) ||
                    !Arrays.equals(opened, DatabaseKeyStore.open(parent, vault, key)))
                throw new AssertionError("Stored key changed");
            Arrays.fill(opened, (byte) 0);
            for (int length : new int[]{0, 59, 61}) {
                Files.write(file, Arrays.copyOf(original, length));
                expectFailure(() -> DatabaseKeyStore.open(parent, vault, key));
            }
            original[12] ^= 1;
            Files.write(file, original);
            expectFailure(() -> DatabaseKeyStore.open(parent, vault, key));
            System.out.println("PASS: JVM sealed key persistence, interrupted publication, collision and damage");
        } finally {
            for (File entry : parent.listFiles()) Files.delete(entry.toPath());
            Files.delete(dir);
        }
    }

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
        storage(vault, key, generator.generateKey());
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
