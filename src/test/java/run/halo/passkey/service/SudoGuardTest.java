package run.halo.passkey.service;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import run.halo.app.core.extension.User;

class SudoGuardTest {

    private static User user(String totpSecret, String email, boolean emailVerified) {
        var user = new User();
        var spec = new User.UserSpec();
        spec.setTotpEncryptedSecret(totpSecret);
        spec.setEmail(email);
        spec.setEmailVerified(emailVerified);
        user.setSpec(spec);
        return user;
    }

    private static MockServerWebExchange exchange(Map<String, Object> sessionAttributes) {
        var exchange = MockServerWebExchange.from(MockServerHttpRequest.post(
                        "https://example.com/apis/api.passkey.halo.run/v1alpha1/passkeys")
                .build());
        var session = exchange.getSession().block();
        session.getAttributes().putAll(sessionAttributes);
        return exchange;
    }

    private static SudoGuard guard() {
        return new SudoGuard(null, new MockEnvironment());
    }

    @Test
    void shouldComputeAvailableSudoMethodsLikeHalo() {
        assertEquals(List.of("totp"), SudoGuard.methodsFor(user("secret", null, false)));
        assertEquals(List.of("email"), SudoGuard.methodsFor(user(null, "a@example.com", true)));
        assertEquals(List.of("totp", "email"), SudoGuard.methodsFor(user("secret", "a@example.com", true)));
        assertEquals(List.of(), SudoGuard.methodsFor(user(null, "a@example.com", false)));
        assertEquals(List.of(), SudoGuard.methodsFor(user("  ", "  ", true)));
        assertEquals(List.of(), SudoGuard.methodsFor(null));
    }

    @Test
    void shouldDetectActiveSudoWindow() {
        var now = Instant.parse("2026-12-19T10:00:00Z");
        var session = exchange(Map.of()).getSession().block();
        var attributes = session.getAttributes();

        assertFalse(SudoGuard.isActive(session, "alice", now));

        attributes.put(SudoGuard.SESSION_USERNAME, "alice");
        attributes.put(SudoGuard.SESSION_EXPIRES_AT, now.plusSeconds(60).toEpochMilli());
        assertTrue(SudoGuard.isActive(session, "alice", now));
        assertFalse(SudoGuard.isActive(session, "bob", now));

        attributes.put(SudoGuard.SESSION_EXPIRES_AT, now.toEpochMilli());
        assertFalse(SudoGuard.isActive(session, "alice", now));
    }

    @Test
    void shouldAllowWhenUserHasNoSudoMethod() {
        var exchange = exchange(Map.of());
        assertDoesNotThrow(() -> guard()
                .requireSudo(exchange, "alice", List.of(), Instant.now())
                .block());
    }

    @Test
    void shouldRequireSudoWhenMethodAvailableButWindowInactive() {
        var now = Instant.parse("2026-12-19T10:00:00Z");
        var exchange = exchange(Map.of());

        var error = assertThrows(
                SudoRequiredSignal.class,
                () -> guard().requireSudo(exchange, "alice", List.of("totp", "email"), now).block());

        assertEquals(List.of("totp", "email"), error.getMethods());
        assertEquals("/apis/api.passkey.halo.run/v1alpha1/passkeys", error.getInstance());
    }

    @Test
    void shouldAllowInsideActiveSudoWindow() {
        var now = Instant.parse("2026-12-19T10:00:00Z");
        var exchange = exchange(Map.of(
                SudoGuard.SESSION_USERNAME, "alice",
                SudoGuard.SESSION_EXPIRES_AT, now.plusSeconds(300).toEpochMilli()));

        assertDoesNotThrow(() -> guard()
                .requireSudo(exchange, "alice", List.of("totp"), now)
                .block());
    }

    @Test
    void shouldRejectExpiredSudoWindow() {
        var now = Instant.parse("2026-12-19T10:00:00Z");
        var exchange = exchange(Map.of(
                SudoGuard.SESSION_USERNAME, "alice",
                SudoGuard.SESSION_EXPIRES_AT, now.minusSeconds(1).toEpochMilli()));

        assertThrows(SudoRequiredSignal.class, () -> guard()
                .requireSudo(exchange, "alice", List.of("email"), now)
                .block());
    }

    @Test
    void shouldSkipSudoWhenDisabledByConfiguration() {
        var env = new MockEnvironment().withProperty("halo.security.sudo.disabled", "true");
        var guard = new SudoGuard(null, env);
        var exchange = exchange(Map.of());

        assertTrue(guard.sudoDisabledByConfiguration());
        assertDoesNotThrow(() -> guard
                .requireSudo(exchange, "alice", List.of("totp"), Instant.now())
                .block());
    }
}
