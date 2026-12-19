package run.halo.passkey.service;

import com.yubico.webauthn.data.ByteArray;
import java.util.Base64;

/**
 * Base64URL helpers that never throw checked exceptions for values produced by this plugin.
 */
public final class WebAuthnBytes {

    private WebAuthnBytes() {}

    public static ByteArray fromBase64Url(String value) {
        return new ByteArray(Base64.getUrlDecoder().decode(value));
    }
}
