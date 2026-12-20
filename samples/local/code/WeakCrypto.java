import java.security.KeyPairGenerator;
import java.security.MessageDigest;

class WeakCrypto {
    void weak() throws Exception {
        MessageDigest.getInstance("MD5");
        MessageDigest.getInstance("SHA-1");
        KeyPairGenerator.getInstance("RSA");
    }
}
