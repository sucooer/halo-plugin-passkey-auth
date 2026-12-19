package run.halo.passkey.service;

import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.AuthenticatorTransport;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import run.halo.passkey.config.PasskeyConfigProvider;
import run.halo.passkey.model.PasskeyCredential;

/**
 * Bridges Halo stored {@link PasskeyCredential} resources to Yubico's {@link CredentialRepository}.
 */
class StoreCredentialRepository implements CredentialRepository {

    private final PasskeyCredentialStore store;

    StoreCredentialRepository(PasskeyCredentialStore store) {
        this.store = store;
    }

    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        return store.listByUsername(username).stream()
                .map(StoreCredentialRepository::toDescriptor)
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }

    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        return Optional.of(WebAuthnBytes.fromBase64Url(PasskeyConfigProvider.userHandleForUsername(username)));
    }

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        return store.findByUserHandle(userHandle.getBase64Url())
                .map(credential -> credential.getSpec().getUsername());
    }

    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        return store.findByCredentialId(credentialId.getBase64Url())
                .filter(credential -> userHandle == null
                        || Objects.equals(credential.getSpec().getUserHandle(), userHandle.getBase64Url()))
                .map(StoreCredentialRepository::toRegisteredCredential);
    }

    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        return store.findByCredentialId(credentialId.getBase64Url())
                .map(credential -> Set.of(toRegisteredCredential(credential)))
                .orElseGet(Set::of);
    }

    private static PublicKeyCredentialDescriptor toDescriptor(PasskeyCredential credential) {
        var spec = credential.getSpec();
        var builder = PublicKeyCredentialDescriptor.builder()
                .id(WebAuthnBytes.fromBase64Url(spec.getCredentialId()));
        if (spec.getTransports() != null && !spec.getTransports().isEmpty()) {
            Set<AuthenticatorTransport> transports = spec.getTransports().stream()
                    .filter(Objects::nonNull)
                    .map(AuthenticatorTransport::of)
                    .collect(Collectors.toCollection(TreeSet::new));
            builder.transports(transports);
        }
        return builder.build();
    }

    private static RegisteredCredential toRegisteredCredential(PasskeyCredential credential) {
        var spec = credential.getSpec();
        var builder = RegisteredCredential.builder()
                .credentialId(WebAuthnBytes.fromBase64Url(spec.getCredentialId()))
                .userHandle(WebAuthnBytes.fromBase64Url(spec.getUserHandle()))
                .publicKeyCose(WebAuthnBytes.fromBase64Url(spec.getPublicKeyCose()))
                .signatureCount(spec.getSignatureCount() == null ? 0L : spec.getSignatureCount());
        if (spec.getBackupEligible() != null) {
            builder.backupEligible(spec.getBackupEligible());
        }
        if (spec.getBackedUp() != null) {
            builder.backupState(spec.getBackedUp());
        }
        return builder.build();
    }
}
