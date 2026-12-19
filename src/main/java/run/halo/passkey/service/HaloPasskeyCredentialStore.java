package run.halo.passkey.service;

import java.util.List;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import run.halo.app.extension.ExtensionClient;
import run.halo.app.extension.ExtensionUtil;
import run.halo.app.extension.ListOptions;
import run.halo.app.extension.index.query.Queries;
import run.halo.passkey.model.PasskeyCredential;

/**
 * {@link PasskeyCredentialStore} backed by Halo custom resources via the synchronous
 * {@link ExtensionClient}.
 */
@Component
@RequiredArgsConstructor
public class HaloPasskeyCredentialStore implements PasskeyCredentialStore {

    private final ExtensionClient client;

    @Override
    public List<PasskeyCredential> listAll() {
        var options = ListOptions.builder().andQuery(ExtensionUtil.notDeleting()).build();
        return client.listAll(PasskeyCredential.class, options, ExtensionUtil.defaultSort());
    }

    @Override
    public List<PasskeyCredential> listByUsername(String username) {
        return client.listAll(
                PasskeyCredential.class, byField("spec.username", username), ExtensionUtil.defaultSort());
    }

    @Override
    public Optional<PasskeyCredential> get(String name) {
        return client.fetch(PasskeyCredential.class, name)
                .filter(credential -> credential.getMetadata().getDeletionTimestamp() == null);
    }

    @Override
    public Optional<PasskeyCredential> findByCredentialId(String credentialId) {
        return client.listAll(PasskeyCredential.class, byField("spec.credentialId", credentialId), ExtensionUtil.defaultSort())
                .stream()
                .filter(credential -> credential.getMetadata().getDeletionTimestamp() == null)
                .findFirst();
    }

    @Override
    public Optional<PasskeyCredential> findByUserHandle(String userHandle) {
        return client.listAll(PasskeyCredential.class, byField("spec.userHandle", userHandle), ExtensionUtil.defaultSort())
                .stream()
                .filter(credential -> credential.getMetadata().getDeletionTimestamp() == null)
                .findFirst();
    }

    @Override
    public void create(PasskeyCredential credential) {
        client.create(credential);
    }

    @Override
    public void update(PasskeyCredential credential) {
        client.update(credential);
    }

    @Override
    public void delete(PasskeyCredential credential) {
        client.delete(credential);
    }

    private static ListOptions byField(String field, String value) {
        return ListOptions.builder()
                .andQuery(Queries.equal(field, value))
                .andQuery(ExtensionUtil.notDeleting())
                .build();
    }
}
