import com.elviocard.security.Wlt1;
import com.elviocard.security.PasswordWrappingKey;
import com.elviocard.security.PasswordWrapper;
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

    public static void main(String[] args) throws Exception {
        var input = new BufferedReader(new InputStreamReader(System.in));
        password(input.readLine().split(" "));
        String line;
        int count = 0;
        while ((line = input.readLine()) != null) {
            byte[][] v = Arrays.stream(line.split(" ")).map(Base64.getUrlDecoder()::decode)
                .toArray(byte[][]::new);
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
        if (count == 0) throw new AssertionError("No vectors");
        System.out.println("PASS: " + count + " JVM envelope and rejection checks");
    }
}
