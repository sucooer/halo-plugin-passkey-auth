package run.halo.passkey.service;

import java.util.List;
import java.util.Optional;
import run.halo.passkey.model.PasskeyCredential;

/**
 * Blocking storage abstraction for passkey credentials.
 *
 * <p>Implementations may block and must only be invoked from a worker thread (never from the
 * event loop).
 */
public interface PasskeyCredentialStore {

    List<PasskeyCredential> listAll();

    List<PasskeyCredential> listByUsername(String username);

    Optional<PasskeyCredential> get(String name);

    Optional<PasskeyCredential> findByCredentialId(String credentialId);

    Optional<PasskeyCredential> findByUserHandle(String userHandle);

    void create(PasskeyCredential credential);

    void update(PasskeyCredential credential);

    void delete(PasskeyCredential credential);
}
