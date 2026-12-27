package com.elviocard.security;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.system.ErrnoException;
import android.system.Os;
import android.security.keystore.KeyProperties;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.UUID;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

/** Native-only database keys. The vault ID must come from the caller's trusted state. */
public final class DeviceDatabaseKey {
    private static final String PROVIDER = "AndroidKeyStore";
    private static final String ALIAS = "com.elviocard.local.database.v1";
    private DeviceDatabaseKey() {}

    private static synchronized SecretKey deviceKey(boolean enroll)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance(PROVIDER);
        store.load(null);
        if (store.containsAlias(ALIAS)) {
            SecretKey existing = (SecretKey) store.getKey(ALIAS, null);
            if (existing == null) throw new GeneralSecurityException("Unavailable device key");
            return existing;
        }
        if (!enroll) throw new GeneralSecurityException("Missing device key");
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER);
        generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true).build());
        return generator.generateKey();
    }

    public static byte[] create(UUID vault) throws GeneralSecurityException, IOException {
        return DatabaseKeyEnvelope.create(vault, deviceKey(true));
    }

    public static void enroll(Context context, UUID vault) throws GeneralSecurityException, IOException {
        DatabaseKeyStore.create(context.getNoBackupFilesDir(), vault, deviceKey(true), (staged, target) -> {
            try {
                // link(2) fails on an existing destination, including a concurrent enrollment.
                Os.link(staged.getAbsolutePath(), target.getAbsolutePath());
            } catch (ErrnoException error) {
                throw new IOException("Cannot publish database key", error);
            }
        });
    }

    /** Never create a new key while trying to reopen an existing vault. */
    public static byte[] load(Context context, UUID vault) throws GeneralSecurityException, IOException {
        return DatabaseKeyStore.open(context.getNoBackupFilesDir(), vault, deviceKey(false));
    }

    /** The caller must clear the returned key immediately after opening SQLCipher. */
    public static byte[] open(UUID vault, byte[] sealed) throws GeneralSecurityException, IOException {
        return DatabaseKeyEnvelope.open(vault, deviceKey(false), sealed);
    }
}
