import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;

public class JWTManual {

    // ============== 1. BASE64URL ENCODE/DECODE ==============
    public static String base64UrlEncode(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    public static byte[] base64UrlDecode(String encoded) {
        return Base64.getUrlDecoder().decode(encoded);
    }

    // ============== 2. BUILD JWT MESSAGE ==============
    public static String buildMessage(String headerJson, String payloadJson) {
        String encodedHeader = base64UrlEncode(headerJson.getBytes(StandardCharsets.UTF_8));
        String encodedPayload = base64UrlEncode(payloadJson.getBytes(StandardCharsets.UTF_8));
        return encodedHeader + "." + encodedPayload;
    }

    // ============== 3. HMAC-SHA256 SIGNATURE ==============
    public static String signHmac(String message, String secret) throws Exception {
        Mac hmac = Mac.getInstance("HmacSHA256");
        SecretKeySpec secretKey = new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        hmac.init(secretKey);
        byte[] signature = hmac.doFinal(message.getBytes(StandardCharsets.UTF_8));
        return base64UrlEncode(signature);
    }

    public static String createJwtHmac(String secret, String subject, String role) throws Exception {
        String header = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        long iat = System.currentTimeMillis() / 1000L;
        long exp = iat + 300;
        String payload = String.format("{\"sub\":\"%s\",\"role\":\"%s\",\"iat\":%d,\"exp\":%d}",
                subject, role, iat, exp);

        String message = buildMessage(header, payload);
        String signature = signHmac(message, secret);
        return message + "." + signature;
    }

    public static boolean verifyHmac(String token, String secret) throws Exception {
        String[] parts = token.split("\\.");
        if (parts.length != 3) return false;
        String message = parts[0] + "." + parts[1];
        String providedSignature = parts[2];
        String calculatedSignature = signHmac(message, secret);
        return providedSignature.equals(calculatedSignature);
    }

    // ============== 4. RSA-SHA256 SIGNATURE ==============
    public static KeyPair generateRsaKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        return keyGen.generateKeyPair();
    }

    public static String signRsa(String message, PrivateKey privateKey) throws Exception {
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(privateKey);
        signature.update(message.getBytes(StandardCharsets.UTF_8));
        byte[] signatureBytes = signature.sign();
        return base64UrlEncode(signatureBytes);
    }

    public static String createJwtRsa(PrivateKey privateKey, String subject, String role) throws Exception {
        String header = "{\"alg\":\"RS256\",\"typ\":\"JWT\"}";
        long iat = System.currentTimeMillis() / 1000L;
        long exp = iat + 300;
        String payload = String.format("{\"sub\":\"%s\",\"role\":\"%s\",\"iat\":%d,\"exp\":%d}",
                subject, role, iat, exp);

        String message = buildMessage(header, payload);
        String signature = signRsa(message, privateKey);
        return message + "." + signature;
    }

    public static boolean verifyRsa(String token, PublicKey publicKey) throws Exception {
        String[] parts = token.split("\\.");
        if (parts.length != 3) return false;
        String message = parts[0] + "." + parts[1];
        String providedSignature = parts[2];

        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initVerify(publicKey);
        signature.update(message.getBytes(StandardCharsets.UTF_8));
        return signature.verify(base64UrlDecode(providedSignature));
    }

    // ============== 5. GENERIC VALIDATION ==============
    enum TokenStatus {
        VALID,
        INVALID_SIGNATURE,
        EXPIRED,
        MALFORMED
    }

    public static TokenStatus validateToken(String token, String hmacSecret, PublicKey rsaPublicKey) {
        try {
            String[] parts = token.split("\\.");
            if (parts.length != 3) return TokenStatus.MALFORMED;

            String headerJson = new String(base64UrlDecode(parts[0]), StandardCharsets.UTF_8);
            String payloadJson = new String(base64UrlDecode(parts[1]), StandardCharsets.UTF_8);

            long exp = extractExp(payloadJson);
            if (exp <= 0) return TokenStatus.MALFORMED;
            long now = System.currentTimeMillis() / 1000L;
            if (now > exp) return TokenStatus.EXPIRED;

            boolean signatureValid;
            if (headerJson.contains("\"alg\":\"HS256\"")) {
                signatureValid = verifyHmac(token, hmacSecret);
            } else if (headerJson.contains("\"alg\":\"RS256\"")) {
                signatureValid = verifyRsa(token, rsaPublicKey);
            } else {
                return TokenStatus.MALFORMED;
            }

            return signatureValid ? TokenStatus.VALID : TokenStatus.INVALID_SIGNATURE;
        } catch (Exception e) {
            return TokenStatus.MALFORMED;
        }
    }

    private static long extractExp(String payloadJson) {
        int expIndex = payloadJson.indexOf("\"exp\":");
        if (expIndex == -1) return 0;

        String expPart = payloadJson.substring(expIndex + 6);
        int endIndex = expPart.indexOf(",");
        if (endIndex == -1) endIndex = expPart.indexOf("}");
        if (endIndex == -1) return 0;

        String expValue = expPart.substring(0, endIndex).trim();
        return Long.parseLong(expValue);
    }

    private static String mutateBase64UrlPart(String part) {
        if (part.isEmpty()) return part;
        char last = part.charAt(part.length() - 1);
        char replacement = (last == 'A') ? 'B' : 'A';
        return part.substring(0, part.length() - 1) + replacement;
    }

    // ============== 6. TESTS ==============
    public static void main(String[] args) throws Exception {
        System.out.println("========== TP JWT: Manual Sign/Verify ==========\n");

        // Test 1: Base64URL
        System.out.println("--- Test 1: Base64URL encoding ---");
        String testString = "Hello World = happiness!";
        String encoded = base64UrlEncode(testString.getBytes(StandardCharsets.UTF_8));
        System.out.println("Original: " + testString);
        System.out.println("Encoded : " + encoded);
        System.out.println("No '=', '+' or '/' : " +
                (!encoded.contains("=") && !encoded.contains("+") && !encoded.contains("/")));
        System.out.println();

        // Test 2: JWT HMAC
        System.out.println("--- Test 2: JWT with HMAC-SHA256 ---");
        String hmacSecret = "mon_secret_super_securise_123";
        String jwtHmac = createJwtHmac(hmacSecret, "ahmed", "admin");
        System.out.println("Token HMAC: " + jwtHmac);
        System.out.println("Verify: " + verifyHmac(jwtHmac, hmacSecret));
        System.out.println();

        // Test 3: JWT RSA
        System.out.println("--- Test 3: JWT with RSA-SHA256 ---");
        KeyPair rsaKeyPair = generateRsaKeyPair();
        String jwtRsa = createJwtRsa(rsaKeyPair.getPrivate(), "ahmed", "admin");
        System.out.println("Token RSA: " + jwtRsa);
        System.out.println("Verify: " + verifyRsa(jwtRsa, rsaKeyPair.getPublic()));
        System.out.println();

        // Test 4: Generic validation
        System.out.println("--- Test 4: Generic validation ---");
        System.out.println("Status token HMAC: " + validateToken(jwtHmac, hmacSecret, rsaKeyPair.getPublic()));
        System.out.println("Status token RSA : " + validateToken(jwtRsa, hmacSecret, rsaKeyPair.getPublic()));
        System.out.println();

        // Test 5: Tamper payload
        System.out.println("--- Test 5: Tamper payload ---");
        String[] parts = jwtHmac.split("\\.");
        String tamperedPayloadToken = parts[0] + "." + mutateBase64UrlPart(parts[1]) + "." + parts[2];
        System.out.println("Verify tampered payload: " + verifyHmac(tamperedPayloadToken, hmacSecret));
        System.out.println();

        // Test 6: Tamper signature
        System.out.println("--- Test 6: Tamper signature ---");
        String tamperedSignatureToken = parts[0] + "." + parts[1] + "." + mutateBase64UrlPart(parts[2]);
        System.out.println("Verify tampered signature: " + verifyHmac(tamperedSignatureToken, hmacSecret));
        System.out.println();

        // Test 7: Wrong HMAC key
        System.out.println("--- Test 7: Wrong HMAC key ---");
        System.out.println("Verify with wrong key: " + verifyHmac(jwtHmac, "mauvaise_cle"));
        System.out.println();

        // Test 8: Wrong RSA public key
        System.out.println("--- Test 8: Wrong RSA public key ---");
        KeyPair wrongKeyPair = generateRsaKeyPair();
        System.out.println("Verify with wrong key: " + verifyRsa(jwtRsa, wrongKeyPair.getPublic()));
        System.out.println();

        // Test 9: Expired token
        System.out.println("--- Test 9: Expired token ---");
        String expiredHeader = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        long pastIat = (System.currentTimeMillis() / 1000L) - 400;
        long pastExp = pastIat + 300;
        String expiredPayload = String.format("{\"sub\":\"%s\",\"role\":\"%s\",\"iat\":%d,\"exp\":%d}",
                "ahmed", "admin", pastIat, pastExp);
        String expiredMessage = buildMessage(expiredHeader, expiredPayload);
        String expiredSignature = signHmac(expiredMessage, hmacSecret);
        String expiredToken = expiredMessage + "." + expiredSignature;
        System.out.println("Status expired token: " + validateToken(expiredToken, hmacSecret, rsaKeyPair.getPublic()));
        System.out.println();

        // Test 10: Malformed token
        System.out.println("--- Test 10: Malformed token ---");
        String malformedToken = "header.payload";
        System.out.println("Status malformed token: " + validateToken(malformedToken, hmacSecret, rsaKeyPair.getPublic()));

        System.out.println("\n========== END ==========");
    }
}
