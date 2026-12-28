import com.elviocard.security.Wlt1;
import com.elviocard.security.PasswordWrappingKey;
import com.elviocard.security.PasswordWrapper;
import com.elviocard.security.RecoveryWrapper;
import com.elviocard.security.PasswordWrapperCodec;
import com.elviocard.security.RecordEnvelope;
import com.elviocard.security.RecordCodec;
import com.elviocard.security.PasswordWrappingKey.Profile;
import java.util.UUID;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.AEADBadTagException;

public class VerifyWlt1 {
    private static void password(String[] fields) throws Exception {
        var decoder = Base64.getUrlDecoder();
        String phrase = new String(decoder.decode(fields[0]), StandardCharsets.UTF_8);
        byte[] salt = decoder.decode(fields[1]);
        UUID vault = UUID.fromString(fields[2]), wrapper = UUID.fromString(fields[4]);
        long epoch = Long.parseLong(fields[3]);
        byte[] expected = decoder.decode(fields[5]);
        var profile = new Profile(fields[6], Integer.parseInt(fields[7]), Integer.parseInt(fields[8]),
                Integer.parseInt(fields[9]), Integer.parseInt(fields[10]), Integer.parseInt(fields[11]), salt);
        for (String value : new String[]{phrase, Normalizer.normalize(phrase, Normalizer.Form.NFC)}) {
            if (!Arrays.equals(expected, PasswordWrappingKey.derive(value, profile, vault, epoch, wrapper)))
                throw new AssertionError("Password wrapping key mismatch");
        }
        if (Arrays.equals(expected, PasswordWrappingKey.derive(phrase.trim(), profile, vault, epoch, wrapper))
                || Arrays.equals(expected, PasswordWrappingKey.derive(phrase, profile, vault, epoch + 1, wrapper)))
            throw new AssertionError("Missing password or epoch binding");
        for (String invalid : new String[]{"", "\ud800", "é".repeat(513)}) {
            try {
                PasswordWrappingKey.derive(invalid, profile, vault, epoch, wrapper);
                throw new AssertionError("Accepted invalid password");
            } catch (IllegalArgumentException expectedFailure) {}
        }
        try {
            new Profile("argon2id", 19, 1, 3, 4, 32, salt);
            throw new AssertionError("Accepted unsupported profile");
        } catch (IllegalArgumentException expectedFailure) {}
        System.out.println("PASS: JVM password derivation and rejection checks");
        var fixture = new PasswordWrapper(vault, epoch, wrapper, salt, decoder.decode(fields[12]),
                decoder.decode(fields[13]), decoder.decode(fields[14]));
        if (!Arrays.equals(fixture.unwrap(phrase), decoder.decode(fields[15])))
            throw new AssertionError("Wrong fixture root");
        byte[] root = PasswordWrapper.newRoot();
        var a = PasswordWrapper.wrap(root, phrase, vault, epoch);
        var b = PasswordWrapper.wrap(root, phrase, vault, epoch);
        if (a.wrapper.equals(b.wrapper) || Arrays.equals(a.salt(), b.salt()) ||
                Arrays.equals(a.nonce(), b.nonce()) || Arrays.equals(root, PasswordWrapper.newRoot()) ||
                !Arrays.equals(root, a.unwrap(phrase)) || !Arrays.equals(root, b.unwrap(phrase)))
            throw new AssertionError("Root wrapping or freshness failed");
        Arrays.fill(root, (byte) 0);
        reject(a, phrase + "x");
        reject(new PasswordWrapper(vault, epoch + 1, a.wrapper, a.salt(), a.nonce(), a.ciphertext(), a.tag()), phrase);
        reject(new PasswordWrapper(vault, epoch, a.wrapper, a.salt(), b.nonce(), a.ciphertext(), a.tag()), phrase);
        reject(new PasswordWrapper(vault, epoch, a.wrapper, a.salt(), a.nonce(), b.ciphertext(), a.tag()), phrase);
        reject(new PasswordWrapper(vault, epoch, a.wrapper, a.salt(), a.nonce(), a.ciphertext(), b.tag()), phrase);
        System.out.println("PASS: JVM root wrapping, freshness and authentication");
    }

    private static void reject(PasswordWrapper value, String phrase) throws Exception {
        try {
            value.unwrap(phrase);
            throw new AssertionError("Unauthenticated root accepted");
        } catch (AEADBadTagException expected) {}
    }

    private static void record(String[] fields, byte[][] v) throws Exception {
        UUID vault = UUID.fromString(fields[16]), object = UUID.fromString(fields[18]);
        com.elviocard.security.VerifyNoteWriter.check(fields[fields.length - 1], v[0], vault);
        com.elviocard.security.VerifyRecordPolicy.check(Arrays.copyOfRange(fields, 23, fields.length), v[0], vault);
        long epoch = Long.parseLong(fields[17]);
        UUID revision = UUID.fromString(fields[19]);
        var fixture = new RecordEnvelope(vault, epoch, object, revision, new UUID[0], v[4], v[6], v[7]);
        if (!Arrays.equals(fixture.open(v[0]), v[8])) throw new AssertionError("Record fixture failed");
        UUID[] parents = {revision};
        var a = RecordEnvelope.seal(v[0], vault, epoch, object, parents, v[8]);
        var b = RecordEnvelope.seal(v[0], vault, epoch, object, parents, v[8]);
        if (a.revision.equals(b.revision) || Arrays.equals(a.nonce(), b.nonce()) ||
                !Arrays.equals(a.open(v[0]), v[8])) throw new AssertionError("Record edit failed");
        rejectRecord(a, new byte[32]);
        rejectRecord(new RecordEnvelope(vault, epoch, object, a.revision, new UUID[0],
                a.nonce(), a.ciphertext(), a.tag()), v[0]);
        rejectRecord(new RecordEnvelope(vault, epoch, UUID.randomUUID(), a.revision, parents,
                a.nonce(), a.ciphertext(), a.tag()), v[0]);
        rejectRecord(new RecordEnvelope(vault, epoch, object, a.revision, parents,
                a.nonce(), b.ciphertext(), a.tag()), v[0]);
        rejectRecord(new RecordEnvelope(vault, epoch, object, a.revision, parents,
                a.nonce(), a.ciphertext(), b.tag()), v[0]);
        try {
            RecordEnvelope.seal(v[0], vault, epoch, object, new UUID[]{revision, revision}, v[8]);
            throw new AssertionError("Duplicate parents accepted");
        } catch (IllegalArgumentException expected) {}
        System.out.println("PASS: JVM record fixture, edits and authentication");
        byte[] wire = RecordCodec.encode(fixture);
        if (!Arrays.equals(java.security.MessageDigest.getInstance("SHA-256").digest(wire),
                Base64.getUrlDecoder().decode(fields[20])) ||
                !Arrays.equals(RecordCodec.open(wire, v[0], vault, epoch, object, revision), v[8]))
            throw new AssertionError("Record codec failed");
        try {
            RecordCodec.open(wire, v[0], vault, epoch, object, UUID.randomUUID());
            throw new AssertionError("Substituted revision accepted");
        } catch (IllegalArgumentException expected) {}
        String json = new String(wire, StandardCharsets.UTF_8);
        for (String invalid : new String[]{json + " ", "{\"v\":1," + json.substring(1),
                json.replace("record", "manifest"), json.replace("null", "0"),
                json.replace("\"v\":1", "\"v\":2"), json.replace("BAQEBAQEBAQEBAQE", "BAQEBAQEBAQEBAQE=")}) {
            try {
                RecordCodec.open(invalid.getBytes(StandardCharsets.UTF_8), v[0], vault, epoch, object, revision);
                throw new AssertionError("Invalid envelope accepted");
            } catch (IllegalArgumentException expected) {}
        }
        String text = new String(v[8], StandardCharsets.UTF_8);
        for (String invalid : new String[]{text + "\n", text.replace("notes", "pin"),
                text.replace("café", "caf\\u00e9"), text.replace("false", "0"),
                "{\"archived\":false," + text.substring(1)}) {
            try {
                if (invalid.equals(text)) throw new AssertionError("Payload mutation had no effect");
                RecordEnvelope.seal(v[0], vault, epoch, object, parents, invalid.getBytes(StandardCharsets.UTF_8));
                throw new AssertionError("Invalid payload accepted");
            } catch (IllegalArgumentException expected) {}
        }
        System.out.println("PASS: JVM canonical codec, identity and payload rejection");
        var decoder = Base64.getUrlDecoder();
        String phrase = new String(decoder.decode(fields[0]), StandardCharsets.UTF_8);
        UUID wrapper = UUID.fromString(fields[4]);
        byte[] digest = decoder.decode(fields[20]);
        byte[] wrapped = PasswordWrapperCodec.encode(new PasswordWrapper(vault, epoch, wrapper,
                decoder.decode(fields[1]), decoder.decode(fields[12]), decoder.decode(fields[13]), decoder.decode(fields[14])));
        if (!Arrays.equals(java.security.MessageDigest.getInstance("SHA-256").digest(wrapped), decoder.decode(fields[21])) ||
                !Arrays.equals(v[0], PasswordWrapperCodec.recover(wrapped, phrase, wrapper, vault, epoch,
                        object, revision, digest, wire))) throw new AssertionError("Wrapper checkpoint failed");
        String w = new String(wrapped, StandardCharsets.UTF_8);
        for (String bad : new String[]{w + " ", "{\"v\":1," + w.substring(1), w.replace("65536", "65537"),
                w.replace("password", "recovery"), w.replace("argon2id", "argon2i"),
                w.replace(wrapper.toString(), UUID.randomUUID().toString()), w.replace("ICEi", "ICE=")}) {
            try {
                PasswordWrapperCodec.recover(bad.getBytes(StandardCharsets.UTF_8), phrase, wrapper,
                        vault, epoch, object, revision, digest, wire);
                throw new AssertionError("Invalid wrapper accepted");
            } catch (IllegalArgumentException expected) {}
        }
        for (byte[] bad : new byte[][]{new byte[0], new byte[32]}) {
            try {
                PasswordWrapperCodec.recover(wrapped, phrase, wrapper, vault, epoch, object, revision, bad, wire);
                throw new AssertionError("Invalid digest accepted");
            } catch (IllegalArgumentException expected) {}
        }
        var unrelated = PasswordWrapper.wrap(new byte[32], phrase, vault, epoch);
        try {
            PasswordWrapperCodec.recover(PasswordWrapperCodec.encode(unrelated), phrase, unrelated.wrapper,
                    vault, epoch, object, revision, digest, wire);
            throw new AssertionError("Unrelated root accepted");
        } catch (AEADBadTagException expected) {}
        System.out.println("PASS: JVM canonical password wrapper and trusted record verification");
    }

    private static void rejectRecord(RecordEnvelope value, byte[] root) throws Exception {
        try {
            value.open(root);
            throw new AssertionError("Unauthenticated record accepted");
        } catch (AEADBadTagException expected) {}
    }

    private static void recovery(String[] fields, byte[][] v) throws Exception {
        UUID vault = UUID.fromString(fields[2]);
        var fixture = new RecoveryWrapper(vault, 1, UUID.fromString(fields[22]), v[4], v[6], v[7]);
        if (!Arrays.equals(fixture.unwrap(v[0], vault, 1), v[8])) throw new AssertionError("Recovery fixture");
        byte[] secret = RecoveryWrapper.newSecret();
        try {
            var a = RecoveryWrapper.wrap(v[8], secret, vault, 1);
            var b = RecoveryWrapper.wrap(v[8], secret, vault, 1);
            if (a.wrapper.equals(b.wrapper) || Arrays.equals(a.nonce(), b.nonce()) ||
                    !Arrays.equals(a.unwrap(secret, vault, 1), v[8])) throw new AssertionError("Recovery wrap");
            try {
                a.unwrap(v[0], vault, 1);
                throw new AssertionError("Wrong recovery secret accepted");
            } catch (AEADBadTagException expected) {}
            try {
                a.unwrap(secret, vault, 2);
                throw new AssertionError("Wrong recovery epoch accepted");
            } catch (IllegalArgumentException expected) {}
        } finally { Arrays.fill(secret, (byte) 0); }
        System.out.println("PASS: JVM recovery fixture, fresh wraps and wrong secret rejection");
    }

    public static void main(String[] args) throws Exception {
        var input = new BufferedReader(new InputStreamReader(System.in));
        String[] fields = input.readLine().split(" ");
        password(fields);
        String line;
        int count = 0;
        while ((line = input.readLine()) != null) {
            byte[][] v = Arrays.stream(line.split(" ")).map(Base64.getUrlDecoder()::decode)
                .toArray(byte[][]::new);
            if (count == 0) record(fields, v);
            if (count == 2) recovery(fields, v);
            byte[] key = Wlt1.derive(v[0], v[1], v[2]);
            if (!Arrays.equals(key, v[3])) throw new AssertionError("Derived key mismatch");
            byte[] plain = Wlt1.open(key, v[4], v[5], v[6], v[7]);
            if (!Arrays.equals(plain, v[8])) throw new AssertionError("Plaintext mismatch");
            v[7][0] ^= 1;
            try {
                Wlt1.open(key, v[4], v[5], v[6], v[7]);
                throw new AssertionError("Accepted modified tag");
            } catch (AEADBadTagException expected) {
                count++;
            }
        }
        if (count < 3) throw new AssertionError("Missing recovery vector");
        System.out.println("PASS: " + count + " JVM envelope and rejection checks");
    }
}
