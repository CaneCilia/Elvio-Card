package com.elviocard.security;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.UUID;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

public final class PasswordWrappingKey {
    private PasswordWrappingKey() {}

    public static byte[] newSalt() {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return salt;
    }

    // Only construct after strict header decoding. Never pass arbitrary costs to Argon2.
    public static final class Profile {
        private final byte[] salt;

        public Profile(String algorithm, int version, int memoryKiB, int iterations,
                       int lanes, int length, byte[] salt) {
            if (!"argon2id".equals(algorithm) || version != 19 || memoryKiB != 65536 ||
                    iterations != 3 || lanes != 4 || length != 32 || salt.length != 16)
                throw new IllegalArgumentException("Unsupported WLT1 profile");
            this.salt = salt.clone();
        }
    }

    // Run on a worker thread. The caller must clear the returned key after use.
    public static byte[] derive(String password, Profile profile, UUID vault, long epoch, UUID wrapper)
            throws GeneralSecurityException {
        UUID nil = new UUID(0, 0);
        if (epoch < 1 || epoch > 9007199254740991L || nil.equals(vault) || nil.equals(wrapper))
            throw new IllegalArgumentException("Invalid wrapper context");
        String nfc = Normalizer.normalize(password, Normalizer.Form.NFC);
        if (nfc.isEmpty() || nfc.length() > 1024 || !StandardCharsets.UTF_8.newEncoder().canEncode(nfc))
            throw new IllegalArgumentException("Invalid password");
        byte[] id = ByteBuffer.allocate(16).putLong(vault.getMostSignificantBits())
                .putLong(vault.getLeastSignificantBits()).array();
        byte[] info = ("[\"Wallet/WLT1/wrap/password\"," + epoch + ",\"" + wrapper + "\"]")
                .getBytes(StandardCharsets.UTF_8);
        byte[] input = new byte[32];
        byte[] bytes = nfc.getBytes(StandardCharsets.UTF_8);
        try {
            if (bytes.length > 1024) throw new IllegalArgumentException("Password too long");
            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                    .withVersion(19).withMemoryAsKB(65536).withIterations(3)
                    .withParallelism(4).withSalt(profile.salt).build());
            generator.generateBytes(bytes, input);
            return Wlt1.derive(input, id, info);
        } finally {
            Arrays.fill(input, (byte) 0);
            Arrays.fill(bytes, (byte) 0);
        }
    }
}
