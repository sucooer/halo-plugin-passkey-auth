package run.halo.passkey.service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebSession;
import reactor.core.publisher.Mono;
import run.halo.app.core.extension.User;
import run.halo.app.core.user.service.UserService;

/**
 * Enforces Halo's session-scoped sudo confirmation for sensitive passkey operations.
 *
 * <p>Halo's sudo protocol ({@code GET /sudo}, {@code POST /sudo/code}, {@code POST /sudo/confirm})
 * writes {@code halo.sudo.expiresAt} and {@code halo.sudo.username} into the web session after a
 * successful confirmation. The two-factor and email providers of Halo 2.28 are supported by
 * computing the same availability conditions as Halo does:
 * <ul>
 *   <li>{@code totp}: the user has a TOTP secret configured</li>
 *   <li>{@code email}: the user has a verified email address</li>
 * </ul>
 * When the user has no available sudo method, confirmation is skipped (mirroring Halo's own
 * behavior for users without any sudo provider). Additional sudo providers contributed by other
 * plugins are not visible to this guard.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SudoGuard {

    static final String SESSION_EXPIRES_AT = "halo.sudo.expiresAt";
    static final String SESSION_USERNAME = "halo.sudo.username";

    private final UserService userService;
    private final Environment environment;

    /**
     * Require an active sudo window for the given session user.
     *
     * @return an empty Mono when allowed; otherwise a {@link SudoRequiredSignal}
     */
    public Mono<Void> requireSudo(ServerWebExchange exchange, String username) {
        return userService
                .getUser(username)
                .flatMap(user -> requireSudo(exchange, username, methodsFor(user), Instant.now()));
    }

    Mono<Void> requireSudo(
            ServerWebExchange exchange, String username, List<String> methods, Instant now) {
        if (sudoDisabledByConfiguration() || methods == null || methods.isEmpty()) {
            return Mono.empty();
        }
        return exchange.getSession()
                .map(session -> isActive(session, username, now))
                .defaultIfEmpty(false)
                .flatMap(active -> {
                    if (active) {
                        return Mono.empty();
                    }
                    return Mono.error(new SudoRequiredSignal(
                            methods, exchange.getRequest().getPath().pathWithinApplication().value()));
                });
    }

    /**
     * Best-effort detection of {@code halo.security.sudo.disabled}. Only system properties and
     * environment variables are visible from a plugin context; values set exclusively in Halo's
     * main {@code application.yaml} cannot be observed here.
     */
    boolean sudoDisabledByConfiguration() {
        String value = environment.getProperty("halo.security.sudo.disabled");
        if (value == null) {
            value = System.getProperty("halo.security.sudo.disabled");
        }
        if (value == null) {
            value = System.getenv("HALO_SECURITY_SUDO_DISABLED");
        }
        return Boolean.parseBoolean(value);
    }

    /**
     * Compute the sudo confirmation methods available to the user, matching Halo 2.28's built-in
     * providers.
     */
    static List<String> methodsFor(User user) {
        var methods = new ArrayList<String>();
        if (user == null || user.getSpec() == null) {
            return methods;
        }
        var spec = user.getSpec();
        if (StringUtils.hasText(spec.getTotpEncryptedSecret())) {
            methods.add("totp");
        }
        if (spec.isEmailVerified() && StringUtils.hasText(spec.getEmail())) {
            methods.add("email");
        }
        return methods;
    }

    /**
     * Check whether the session currently holds a valid sudo window for the user.
     */
    static boolean isActive(WebSession session, String username, Instant now) {
        if (session == null || !StringUtils.hasText(username)) {
            return false;
        }
        var attributes = session.getAttributes();
        var sessionUsername = attributes.get(SESSION_USERNAME);
        var expiresAt = attributes.get(SESSION_EXPIRES_AT);
        if (!username.equals(sessionUsername) || !(expiresAt instanceof Number number)) {
            return false;
        }
        return Instant.ofEpochMilli(number.longValue()).isAfter(now);
    }
}
