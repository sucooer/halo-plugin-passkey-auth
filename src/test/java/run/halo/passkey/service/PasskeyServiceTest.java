package run.halo.passkey.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import com.yubico.webauthn.data.UserVerificationRequirement;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import run.halo.passkey.config.PasskeyConfigProvider;
import run.halo.passkey.config.RpConfig;
import run.halo.passkey.model.PasskeyCredential;

class PasskeyServiceTest {

    private static final RpConfig CONFIG =
            new RpConfig("example.com", "Halo Test", Set.of("https://example.com"));
    private static final byte[] ALICE_HANDLE = Base64.getUrlDecoder()
            .decode(PasskeyConfigProvider.userHandleForUsername("alice"));

    private InMemoryStore store;
    private PasskeyService service;

    @BeforeEach
    void setUp() {
        store = new InMemoryStore();
        service = new PasskeyService(store);
    }

    @Test
    void shouldRegisterAndLoginWithPasskey() throws Exception {
        var options = service.startRegistration(CONFIG, "alice", "Alice");
        assertEquals("example.com", options.getRp().getId());
        assertEquals("Halo Test", options.getRp().getName());
        assertEquals("alice", options.getUser().getName());
        assertEquals("Alice", options.getUser().getDisplayName());
        assertEquals(
                PasskeyConfigProvider.userHandleForUsername("alice"),
                options.getUser().getId().getBase64Url());
        assertTrue(options.toCredentialsCreateJson().startsWith("{\"publicKey\":"));
        assertEquals(
                UserVerificationRequirement.REQUIRED,
                options.getAuthenticatorSelection().orElseThrow().getUserVerification().orElseThrow());

        var authenticator = new SoftwareAuthenticator("example.com", "https://example.com", ALICE_HANDLE);
        String registrationJson = authenticator.registrationResponseJson(
                options.getChallenge().getBase64Url());

        var credential = service.finishRegistration(CONFIG, options, "alice", "  我的 MacBook  ", registrationJson);

        assertEquals("alice", credential.getSpec().getUsername());
        assertEquals(authenticator.credentialIdBase64Url(), credential.getSpec().getCredentialId());
        assertEquals("我的 MacBook", credential.getSpec().getLabel());
        assertEquals(0L, credential.getSpec().getSignatureCount());
        assertEquals("example.com", credential.getSpec().getRpId());
        assertNotNull(credential.getSpec().getCreatedAt());
        assertTrue(credential.getSpec().getTransports().contains("internal"));
        assertEquals(1, store.listByUsername("alice").size());

        // login: usernameless, challenge stored as JSON and restored
        var assertionRequest = service.startAssertion(CONFIG);
        assertTrue(assertionRequest.getPublicKeyCredentialRequestOptions().getAllowCredentials().isEmpty());
        assertEquals(
                Optional.of(UserVerificationRequirement.REQUIRED),
                assertionRequest.getPublicKeyCredentialRequestOptions().getUserVerification());
        assertTrue(assertionRequest.toCredentialsGetJson().startsWith("{\"publicKey\":"));
        var restoredRequest = PasskeyService.parseAssertionRequest(assertionRequest.toJson());

        String assertionJson = authenticator.assertionResponseJson(
                restoredRequest.getPublicKeyCredentialRequestOptions().getChallenge().getBase64Url(), 1);
        var outcome = service.finishAssertion(CONFIG, restoredRequest, assertionJson);

        assertEquals("alice", outcome.username());
        assertEquals(credential.getMetadata().getName(), outcome.credential().getMetadata().getName());
        assertEquals(1L, outcome.credential().getSpec().getSignatureCount());
        assertNotNull(outcome.credential().getSpec().getLastUsedAt());
        assertTrue(outcome.result().isUserVerified());
        assertEquals(1L, store.get(credential.getMetadata().getName()).orElseThrow().getSpec().getSignatureCount());
    }

    @Test
    void shouldRejectDuplicateRegistration() {
        var options = service.startRegistration(CONFIG, "alice", "Alice");
        var authenticator = new SoftwareAuthenticator("example.com", "https://example.com", ALICE_HANDLE);
        String registrationJson = authenticator.registrationResponseJson(
                options.getChallenge().getBase64Url());
        service.finishRegistration(CONFIG, options, "alice", null, registrationJson);

        var secondOptions = service.startRegistration(CONFIG, "alice", "Alice");
        assertFalse(secondOptions.getExcludeCredentials().isEmpty());
        String secondJson = authenticator.registrationResponseJson(
                secondOptions.getChallenge().getBase64Url());
        var error = assertThrows(
                PasskeyException.class,
                () -> service.finishRegistration(CONFIG, secondOptions, "alice", null, secondJson));
        assertTrue(
                "credential-exists".equals(error.getCode()) || "registration-failed".equals(error.getCode()),
                "unexpected code: " + error.getCode());
    }

    @Test
    void shouldRejectRegistrationWithoutUserVerification() {
        var options = service.startRegistration(CONFIG, "alice", "Alice");
        var authenticator = new SoftwareAuthenticator("example.com", "https://example.com", ALICE_HANDLE);
        String registrationJson = authenticator.registrationResponseJson(
                options.getChallenge().getBase64Url(), false);

        var error = assertThrows(
                PasskeyException.class,
                () -> service.finishRegistration(CONFIG, options, "alice", "No UV", registrationJson));
        assertTrue(
                "user-verification-required".equals(error.getCode())
                        || "registration-failed".equals(error.getCode()),
                "unexpected code: " + error.getCode());
        assertTrue(store.listByUsername("alice").isEmpty());
    }

    @Test
    void shouldRejectAssertionWithoutUserVerification() {
        var options = service.startRegistration(CONFIG, "alice", "Alice");
        var authenticator = new SoftwareAuthenticator("example.com", "https://example.com", ALICE_HANDLE);
        service.finishRegistration(
                CONFIG,
                options,
                "alice",
                null,
                authenticator.registrationResponseJson(options.getChallenge().getBase64Url()));

        var assertionRequest = service.startAssertion(CONFIG);
        String assertionJson = authenticator.assertionResponseJson(
                assertionRequest.getPublicKeyCredentialRequestOptions().getChallenge().getBase64Url(),
                1,
                "https://example.com",
                false);

        var error = assertThrows(
                PasskeyException.class,
                () -> service.finishAssertion(CONFIG, assertionRequest, assertionJson));
        assertEquals(HttpStatus.UNAUTHORIZED, error.getStatus());
        assertTrue(
                "user-verification-required".equals(error.getCode())
                        || "assertion-failed".equals(error.getCode()),
                "unexpected code: " + error.getCode());
        var stored = store.listByUsername("alice").get(0);
        assertEquals(0L, stored.getSpec().getSignatureCount());
        assertEquals(null, stored.getSpec().getLastUsedAt());
    }

    @Test
    void shouldRejectAssertionFromUnexpectedOrigin() {
        var options = service.startRegistration(CONFIG, "alice", "Alice");
        var authenticator = new SoftwareAuthenticator("example.com", "https://example.com", ALICE_HANDLE);
        service.finishRegistration(
                CONFIG, options, "alice", null, authenticator.registrationResponseJson(options.getChallenge().getBase64Url()));

        var assertionRequest = service.startAssertion(CONFIG);
        String assertionJson = authenticator.assertionResponseJson(
                assertionRequest.getPublicKeyCredentialRequestOptions().getChallenge().getBase64Url(),
                1,
                "https://evil.test");

        var error = assertThrows(
                PasskeyException.class, () -> service.finishAssertion(CONFIG, assertionRequest, assertionJson));
        assertEquals("assertion-failed", error.getCode());
    }

    @Test
    void shouldRejectSignatureCountRegression() {
        var options = service.startRegistration(CONFIG, "alice", "Alice");
        var authenticator = new SoftwareAuthenticator("example.com", "https://example.com", ALICE_HANDLE);
        service.finishRegistration(
                CONFIG, options, "alice", null, authenticator.registrationResponseJson(options.getChallenge().getBase64Url()));

        var firstRequest = service.startAssertion(CONFIG);
        String firstAssertion = authenticator.assertionResponseJson(
                firstRequest.getPublicKeyCredentialRequestOptions().getChallenge().getBase64Url(), 5);
        service.finishAssertion(CONFIG, firstRequest, firstAssertion);

        var secondRequest = service.startAssertion(CONFIG);
        String secondAssertion = authenticator.assertionResponseJson(
                secondRequest.getPublicKeyCredentialRequestOptions().getChallenge().getBase64Url(), 4);
        var error = assertThrows(
                PasskeyException.class, () -> service.finishAssertion(CONFIG, secondRequest, secondAssertion));
        assertEquals("assertion-failed", error.getCode());
        assertEquals(5L, store.listByUsername("alice").get(0).getSpec().getSignatureCount());
    }

    @Test
    void shouldRejectMalformedResponses() {
        var options = service.startRegistration(CONFIG, "alice", "Alice");
        var error = assertThrows(
                PasskeyException.class,
                () -> service.finishRegistration(CONFIG, options, "alice", null, "not-json"));
        assertEquals("invalid-registration-response", error.getCode());

        var assertionRequest = service.startAssertion(CONFIG);
        var assertionError = assertThrows(
                PasskeyException.class, () -> service.finishAssertion(CONFIG, assertionRequest, "{}"));
        assertEquals("invalid-assertion-response", assertionError.getCode());
    }

    @Test
    void shouldLimitCredentialsPerUser() {
        for (int i = 0; i < PasskeyService.MAX_CREDENTIALS_PER_USER; i++) {
            var credential = new PasskeyCredential();
            var metadata = new run.halo.app.extension.Metadata();
            metadata.setName("passkey-" + i);
            credential.setMetadata(metadata);
            credential.setSpec(PasskeyCredential.Spec.builder()
                    .username("alice")
                    .credentialId("cred-" + i)
                    .userHandle(PasskeyConfigProvider.userHandleForUsername("alice"))
                    .publicKeyCose("cose")
                    .signatureCount(0L)
                    .build());
            store.create(credential);
        }
        var error = assertThrows(PasskeyException.class, () -> service.startRegistration(CONFIG, "alice", "Alice"));
        assertEquals("too-many-credentials", error.getCode());
    }

    @Test
    void shouldSanitizeLabels() {
        assertEquals("通行密钥", PasskeyService.sanitizeLabel(null));
        assertEquals("通行密钥", PasskeyService.sanitizeLabel("   "));
        assertEquals("a b", PasskeyService.sanitizeLabel("  a\n\tb  "));
        assertEquals(64, PasskeyService.sanitizeLabel("x".repeat(100)).length());
    }

    private static final class InMemoryStore implements PasskeyCredentialStore {

        private final Map<String, PasskeyCredential> byName = new LinkedHashMap<>();

        @Override
        public List<PasskeyCredential> listAll() {
            return new ArrayList<>(byName.values());
        }

        @Override
        public List<PasskeyCredential> listByUsername(String username) {
            return byName.values().stream()
                    .filter(c -> username.equals(c.getSpec().getUsername()))
                    .toList();
        }

        @Override
        public Optional<PasskeyCredential> get(String name) {
            return Optional.ofNullable(byName.get(name));
        }

        @Override
        public Optional<PasskeyCredential> findByCredentialId(String credentialId) {
            return byName.values().stream()
                    .filter(c -> credentialId.equals(c.getSpec().getCredentialId()))
                    .findFirst();
        }

        @Override
        public Optional<PasskeyCredential> findByUserHandle(String userHandle) {
            return byName.values().stream()
                    .filter(c -> userHandle.equals(c.getSpec().getUserHandle()))
                    .findFirst();
        }

        @Override
        public void create(PasskeyCredential credential) {
            byName.put(credential.getMetadata().getName(), credential);
        }

        @Override
        public void update(PasskeyCredential credential) {
            byName.put(credential.getMetadata().getName(), credential);
        }

        @Override
        public void delete(PasskeyCredential credential) {
            byName.remove(credential.getMetadata().getName());
        }
    }
}
