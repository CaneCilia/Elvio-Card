package com.elviocard.security;

import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.SecretKey;

/** Single-file local storage. The parent is an existing app-private, backup-excluded directory. */
final class DatabaseKeyStore {
    interface Publisher {
        // Atomically publish a complete file and fail if target already exists.
        void link(File staged, File target) throws IOException;
    }

    private DatabaseKeyStore() {}

    private static File path(File parent, UUID vault) throws IOException {
        if (parent == null || !parent.isAbsolute() || !parent.isDirectory())
            throw new IOException("Private database directory unavailable");
        if (vault.version() != 4 || vault.variant() != 2)
            throw new IllegalArgumentException("Expected a random vault UUID");
        return new File(parent, "database-" + vault + ".v1.sealed");
    }

    static void create(File parent, UUID vault, SecretKey deviceKey, Publisher publisher)
            throws IOException, GeneralSecurityException {
        File target = path(parent, vault);
        if (target.exists()) throw new IOException("Database key already exists");
        byte[] sealed = DatabaseKeyEnvelope.create(vault, deviceKey);
        File staged = File.createTempFile("database-", ".pending", parent);
        try {
            try (FileOutputStream out = new FileOutputStream(staged)) {
                out.write(sealed);
                out.getFD().sync();
            }
            byte[] verified = read(staged, vault, deviceKey);
            Arrays.fill(verified, (byte) 0);
            publisher.link(staged, target);
        } finally {
            // A crash or cleanup failure can leave only an encrypted, ignored staging file.
            staged.delete();
        }
    }

    static byte[] open(File parent, UUID vault, SecretKey deviceKey)
            throws IOException, GeneralSecurityException {
        return read(path(parent, vault), vault, deviceKey);
    }

    private static byte[] read(File source, UUID vault, SecretKey deviceKey)
            throws IOException, GeneralSecurityException {
        byte[] sealed = new byte[60];
        try (DataInputStream in = new DataInputStream(new FileInputStream(source))) {
            in.readFully(sealed);
            if (in.read() != -1) throw new IOException("Trailing database key bytes");
        }
        return DatabaseKeyEnvelope.open(vault, deviceKey, sealed);
    }
}
