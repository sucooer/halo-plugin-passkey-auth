package run.halo.passkey.service;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Minimal software authenticator used to exercise the full WebAuthn registration and assertion
 * ceremonies in tests. Produces "none" attestation and ES256 assertions.
 */
final class SoftwareAuthenticator {

    private final KeyPair keyPair;
    private final byte[] credentialId;
    private final byte[] userHandle;
    private final String rpId;
    private final String origin;
    private long signatureCount;

    SoftwareAuthenticator(String rpId, String origin, byte[] userHandle) {
        this.rpId = rpId;
        this.origin = origin;
        this.userHandle = userHandle;
        this.credentialId = new byte[32];
        new SecureRandom().nextBytes(this.credentialId);
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            this.keyPair = generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    String credentialIdBase64Url() {
        return base64Url(credentialId);
    }

    String registrationResponseJson(String challengeBase64Url) {
        return registrationResponseJson(challengeBase64Url, true);
    }

    String registrationResponseJson(String challengeBase64Url, boolean userVerified) {
        try {
            byte[] clientDataJson = ("{\"type\":\"webauthn.create\",\"challenge\":\"" + challengeBase64Url
                            + "\",\"origin\":\"" + origin + "\",\"crossOrigin\":false}")
                    .getBytes(StandardCharsets.UTF_8);

            byte[] coseKey = cborKey();
            ByteArrayOutputStream authData = new ByteArrayOutputStream();
            authData.writeBytes(sha256(rpId.getBytes(StandardCharsets.UTF_8)));
            authData.write(0x41 | (userVerified ? 0x04 : 0)); // UP | (UV) | AT
            authData.writeBytes(int32(0));
            authData.writeBytes(new byte[16]); // AAGUID
            authData.write((credentialId.length >> 8) & 0xFF);
            authData.write(credentialId.length & 0xFF);
            authData.writeBytes(credentialId);
            authData.writeBytes(coseKey);

            Map<Object, Object> attestationObject = new LinkedHashMap<>();
            attestationObject.put("fmt", "none");
            attestationObject.put("attStmt", new LinkedHashMap<>());
            attestationObject.put("authData", authData.toByteArray());

            String credentialIdB64 = base64Url(credentialId);
            return "{\"id\":\"" + credentialIdB64 + "\",\"rawId\":\"" + credentialIdB64
                    + "\",\"type\":\"public-key\",\"clientExtensionResults\":{},"
                    + "\"response\":{\"clientDataJSON\":\"" + base64Url(clientDataJson)
                    + "\",\"attestationObject\":\"" + base64Url(cbor(attestationObject))
                    + "\",\"transports\":[\"internal\",\"hybrid\"]}}";
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    String assertionResponseJson(String challengeBase64Url, long newSignatureCount) {
        return assertionResponseJson(challengeBase64Url, newSignatureCount, origin, true);
    }

    String assertionResponseJson(String challengeBase64Url, long newSignatureCount, String assertionOrigin) {
        return assertionResponseJson(challengeBase64Url, newSignatureCount, assertionOrigin, true);
    }

    String assertionResponseJson(
            String challengeBase64Url, long newSignatureCount, String assertionOrigin, boolean userVerified) {
        this.signatureCount = newSignatureCount;
        try {
            byte[] clientDataJson = ("{\"type\":\"webauthn.get\",\"challenge\":\"" + challengeBase64Url
                            + "\",\"origin\":\"" + assertionOrigin + "\",\"crossOrigin\":false}")
                    .getBytes(StandardCharsets.UTF_8);

            ByteArrayOutputStream authData = new ByteArrayOutputStream();
            authData.writeBytes(sha256(rpId.getBytes(StandardCharsets.UTF_8)));
            authData.write(0x01 | (userVerified ? 0x04 : 0)); // UP | (UV)
            authData.writeBytes(int32(newSignatureCount));
            byte[] authDataBytes = authData.toByteArray();

            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initSign(keyPair.getPrivate());
            signature.update(authDataBytes);
            signature.update(sha256(clientDataJson));
            byte[] signatureBytes = signature.sign();

            String credentialIdB64 = base64Url(credentialId);
            String userHandleJson = userHandle == null ? "null" : "\"" + base64Url(userHandle) + "\"";
            return "{\"id\":\"" + credentialIdB64 + "\",\"rawId\":\"" + credentialIdB64
                    + "\",\"type\":\"public-key\",\"clientExtensionResults\":{},"
                    + "\"response\":{\"clientDataJSON\":\"" + base64Url(clientDataJson)
                    + "\",\"authenticatorData\":\"" + base64Url(authDataBytes)
                    + "\",\"signature\":\"" + base64Url(signatureBytes)
                    + "\",\"userHandle\":" + userHandleJson + "}}";
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    long signatureCount() {
        return signatureCount;
    }

    private byte[] cborKey() {
        ECPublicKey publicKey = (ECPublicKey) keyPair.getPublic();
        Map<Object, Object> key = new LinkedHashMap<>();
        key.put(1, 2); // kty: EC2
        key.put(3, -7); // alg: ES256
        key.put(-1, 1); // crv: P-256
        key.put(-2, fixed32(publicKey.getW().getAffineX()));
        key.put(-3, fixed32(publicKey.getW().getAffineY()));
        return cbor(key);
    }

    private static byte[] fixed32(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length == 32) {
            return bytes;
        }
        if (bytes.length > 32) {
            return Arrays.copyOfRange(bytes, bytes.length - 32, bytes.length);
        }
        byte[] padded = new byte[32];
        System.arraycopy(bytes, 0, padded, 32 - bytes.length, bytes.length);
        return padded;
    }

    private static byte[] int32(long value) {
        return new byte[] {
            (byte) ((value >> 24) & 0xFF),
            (byte) ((value >> 16) & 0xFF),
            (byte) ((value >> 8) & 0xFF),
            (byte) (value & 0xFF)
        };
    }

    private static byte[] sha256(byte[] input) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(input);
    }

    private static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static byte[] cbor(Object value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeCbor(out, value);
        return out.toByteArray();
    }

    private static void writeCbor(ByteArrayOutputStream out, Object value) {
        if (value instanceof Integer number) {
            writeHeader(out, number >= 0 ? 0 : 1, number >= 0 ? number : -1 - number);
        } else if (value instanceof byte[] bytes) {
            writeHeader(out, 2, bytes.length);
            out.writeBytes(bytes);
        } else if (value instanceof String text) {
            byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
            writeHeader(out, 3, bytes.length);
            out.writeBytes(bytes);
        } else if (value instanceof Map<?, ?> map) {
            writeHeader(out, 5, map.size());
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                writeCbor(out, entry.getKey());
                writeCbor(out, entry.getValue());
            }
        } else {
            throw new IllegalArgumentException("Unsupported CBOR value: " + value);
        }
    }

    private static void writeHeader(ByteArrayOutputStream out, int majorType, int argument) {
        int prefix = majorType << 5;
        if (argument < 24) {
            out.write(prefix | argument);
        } else if (argument < 256) {
            out.write(prefix | 24);
            out.write(argument);
        } else {
            out.write(prefix | 25);
            out.write((argument >> 8) & 0xFF);
            out.write(argument & 0xFF);
        }
    }
}
