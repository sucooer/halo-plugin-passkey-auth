package run.halo.passkey.config;

import java.util.Set;

/**
 * Resolved WebAuthn Relying Party configuration.
 *
 * @param rpId Relying Party ID, i.e. the effective domain
 * @param rpName human readable Relying Party name
 * @param origins allowed origins (scheme://host[:port]) expected in client data
 */
public record RpConfig(String rpId, String rpName, Set<String> origins) {}
