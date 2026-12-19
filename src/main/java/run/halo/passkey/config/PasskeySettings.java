package run.halo.passkey.config;

/**
 * Settings values read from the plugin settings form. Any field may be {@code null} or blank.
 *
 * @param rpId optional Relying Party ID override, e.g. {@code example.com}
 * @param rpName optional Relying Party display name
 * @param origins additional allowed origins, one per line
 */
public record PasskeySettings(String rpId, String rpName, String origins) {

    public static final String GROUP = "passkey";

    public static PasskeySettings empty() {
        return new PasskeySettings(null, null, null);
    }
}
