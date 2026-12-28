package com.elviocard.security;

import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;

public final class VerifyRecordPolicy {
    public static void check(String[] cases, byte[] root, UUID vault) throws Exception {
        if (cases.length == 0) throw new AssertionError("Missing write checks");
        for (String test : cases) {
            String[] parts = test.split(":", 2);
            byte[] payload = Base64.getUrlDecoder().decode(parts[1]);
            boolean allow = parts[0].equals("allow");
            // Schema-valid legacy content remains readable even when a new write is prohibited.
            if (!parts[0].equals("invalid")) RecordCodec.validate(payload);
            RecordEnvelope envelope;
            try {
                envelope = RecordEnvelope.seal(root, vault, 1, UUID.randomUUID(), new UUID[0], payload);
            } catch (IllegalArgumentException rejected) {
                if (allow) throw new AssertionError("Allowed record rejected", rejected);
                continue;
            }
            if (!allow || !Arrays.equals(envelope.open(root), payload))
                throw new AssertionError("Unexpected native write result");
        }
        System.out.println("PASS: " + cases.length + " JVM record write policy checks");
    }
}
