package run.halo.passkey.model;

import io.swagger.v3.oas.annotations.media.Schema;
import java.util.List;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.EqualsAndHashCode;
import lombok.NoArgsConstructor;
import lombok.ToString;
import run.halo.app.extension.AbstractExtension;
import run.halo.app.extension.GVK;

/**
 * A WebAuthn credential (passkey) bound to a Halo user.
 *
 * <p>Only public information is stored here. The private key never leaves the authenticator.
 */
@Data
@EqualsAndHashCode(callSuper = true)
@ToString(callSuper = true)
@GVK(
        group = PasskeyCredential.GROUP,
        version = PasskeyCredential.VERSION,
        kind = "PasskeyCredential",
        plural = "passkeycredentials",
        singular = "passkeycredential")
public class PasskeyCredential extends AbstractExtension {

    public static final String GROUP = "passkey.halo.run";
    public static final String VERSION = "v1alpha1";

    private Spec spec;

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    @Schema(name = "PasskeyCredentialSpec")
    public static class Spec {

        /** Owner username (Halo {@code metadata.name} of the user). */
        @Schema(requiredMode = Schema.RequiredMode.REQUIRED)
        private String username;

        /** Base64URL encoded credential id. */
        @Schema(requiredMode = Schema.RequiredMode.REQUIRED)
        private String credentialId;

        /** Base64URL encoded WebAuthn user handle (deterministic hash of username). */
        @Schema(requiredMode = Schema.RequiredMode.REQUIRED)
        private String userHandle;

        /** Base64URL encoded COSE public key. */
        @Schema(requiredMode = Schema.RequiredMode.REQUIRED)
        private String publicKeyCose;

        /** Last known signature counter, used for clone detection. */
        @Schema(requiredMode = Schema.RequiredMode.REQUIRED)
        private Long signatureCount;

        /** User friendly name of this passkey. */
        private String label;

        /** Authenticator AAGUID in hex. */
        private String aaguid;

        /** Reported authenticator transports, e.g. internal, hybrid, usb, nfc, ble. */
        private List<String> transports;

        /** Whether the credential is eligible for backup (synced passkeys). */
        private Boolean backupEligible;

        /** Whether the credential is currently backed up. */
        private Boolean backedUp;

        /** Relying party id used when the credential was registered. */
        private String rpId;

        /** Creation time in epoch milliseconds. */
        private Long createdAt;

        /** Last successful login time in epoch milliseconds. */
        private Long lastUsedAt;
    }
}
