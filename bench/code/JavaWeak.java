// Planted ECDSA use. Not production code.
import java.security.KeyPairGenerator;

class JavaWeak {
    void make() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        // ECDSA signatures are quantum-vulnerable.
    }
}
