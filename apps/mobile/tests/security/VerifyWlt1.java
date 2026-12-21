import com.elviocard.security.Wlt1;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.AEADBadTagException;

public class VerifyWlt1 {
    public static void main(String[] args) throws Exception {
        var input = new BufferedReader(new InputStreamReader(System.in));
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
