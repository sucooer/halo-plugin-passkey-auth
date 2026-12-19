package run.halo.passkey.endpoint;

import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.web.reactive.function.server.RequestPredicates.contentType;

import com.yubico.webauthn.AssertionRequest;
import java.net.URI;
import java.time.Instant;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.ReactiveUserDetailsService;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.server.context.ServerSecurityContextRepository;
import org.springframework.security.web.server.savedrequest.ServerRequestCache;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.ServerWebInputException;
import org.springframework.web.server.WebSession;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;
import run.halo.app.core.extension.endpoint.CustomEndpoint;
import run.halo.app.core.user.service.UserService;
import run.halo.app.extension.GroupVersion;
import run.halo.app.security.LoginHandlerEnhancer;
import run.halo.passkey.config.PasskeyConfigProvider;
import run.halo.passkey.model.PasskeyCredential;
import run.halo.passkey.service.PasskeyCredentialStore;
import run.halo.passkey.service.PasskeyException;
import run.halo.passkey.service.PasskeyService;
import run.halo.passkey.service.SudoGuard;
import run.halo.passkey.service.SudoRequiredSignal;
import run.halo.passkey.service.TwoFactorSupport;

/**
 * Passkey (WebAuthn) endpoints exposed under {@code /apis/api.passkey.halo.run/v1alpha1}.
 *
 * <p>Public (anonymous) endpoints:
 * <ul>
 *   <li>{@code POST /login-options}</li>
 *   <li>{@code POST /login}</li>
 * </ul>
 *
 * <p>Authenticated endpoints:
 * <ul>
 *   <li>{@code POST /registration-options}</li>
 *   <li>{@code POST /passkeys?label=...}</li>
 *   <li>{@code GET /passkeys}</li>
 *   <li>{@code PATCH /passkeys/{name}?label=...}</li>
 *   <li>{@code DELETE /passkeys/{name}}</li>
 * </ul>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class PasskeyEndpoint implements CustomEndpoint {

    public static final String API_GROUP = "api.passkey.halo.run";
    public static final String API_VERSION = "v1alpha1";

    static final String SESSION_LOGIN_REQUEST = "run.halo.passkey.login.request";
    static final String SESSION_REGISTRATION_REQUEST = "run.halo.passkey.registration.request";
    static final String SESSION_REGISTRATION_USERNAME = "run.halo.passkey.registration.username";
    /**
     * Session attribute understood by Halo's login parameter request cache. Used to preserve the
     * "remember me" choice across Halo's built-in two-factor challenge.
     */
    static final String SESSION_REMEMBER_ME =
            "run.halo.app.security.WebSessionLoginParameterRequestCache.remember-me";

    private static final String TWO_FACTOR_REDIRECT = "/challenges/two-factor/totp";
    private static final String DEFAULT_REDIRECT = "/uc";
    private static final String ANONYMOUS_USER = "anonymousUser";

    private final PasskeyService passkeyService;
    private final PasskeyCredentialStore credentialStore;
    private final PasskeyConfigProvider configProvider;
    private final ReactiveUserDetailsService userDetailsService;
    private final UserService userService;
    private final ServerSecurityContextRepository securityContextRepository;
    private final LoginHandlerEnhancer loginHandlerEnhancer;
    private final ServerRequestCache serverRequestCache;
    private final SudoGuard sudoGuard;

    /**
     * View object returned to the Console UI.
     */
    public record PasskeyView(
            String name,
            String label,
            String createdAt,
            String lastUsedAt,
            Boolean backupEligible,
            Boolean backedUp,
            String aaguid,
            List<String> transports,
            String rpId) {}

    @Override
    public GroupVersion groupVersion() {
        return new GroupVersion(API_GROUP, API_VERSION);
    }

    @Override
    public RouterFunction<ServerResponse> endpoint() {
        return RouterFunctions.route()
                .POST("/login-options", this::createLoginOptions)
                .POST("/login", contentType(APPLICATION_JSON), this::finishLogin)
                .POST("/registration-options", this::createRegistrationOptions)
                .POST("/passkeys", contentType(APPLICATION_JSON), this::finishRegistration)
                .GET("/passkeys", this::listPasskeys)
                .PATCH("/passkeys/{name}", this::renamePasskey)
                .DELETE("/passkeys/{name}", this::deletePasskey)
                .build();
    }

    // ---------------------------------------------------------------------------------------------
    // Login (anonymous, no bearer/session authentication required)
    // ---------------------------------------------------------------------------------------------

    private Mono<ServerResponse> createLoginOptions(ServerRequest request) {
        var exchange = request.exchange();
        return configProvider
                .resolve(exchange)
                .flatMap(config -> Mono.fromCallable(() -> {
                            AssertionRequest assertionRequest = passkeyService.startAssertion(config);
                            return new PendingAssertion(assertionRequest.toJson(), assertionRequest.toCredentialsGetJson());
                        })
                        .subscribeOn(Schedulers.boundedElastic()))
                .flatMap(pending -> exchange.getSession()
                        .doOnNext(session -> session.getAttributes().put(SESSION_LOGIN_REQUEST, pending.cachedRequestJson()))
                        .then(ServerResponse.ok()
                                .contentType(APPLICATION_JSON)
                                .bodyValue(pending.clientOptionsJson())))
                .onErrorResume(this::errorResponse);
    }

    private Mono<ServerResponse> finishLogin(ServerRequest request) {
        var exchange = request.exchange();
        boolean rememberMe = request.queryParam("remember-me")
                .map(value -> Boolean.parseBoolean(value.trim()))
                .orElse(false);
        return exchange.getSession()
                .flatMap(session -> {
                    var attributes = session.getAttributes();
                    var pendingJson = (String) attributes.remove(SESSION_LOGIN_REQUEST);
                    if (!StringUtils.hasText(pendingJson)) {
                        return Mono.error(new PasskeyException(
                                HttpStatus.BAD_REQUEST, "challenge-missing", "登录 challenge 已失效，请刷新登录页后重试。"));
                    }
                    return request.bodyToMono(String.class)
                            .filter(StringUtils::hasText)
                            .switchIfEmpty(Mono.error(new PasskeyException(
                                    HttpStatus.BAD_REQUEST, "empty-response", "缺少通行密钥响应。")))
                            .flatMap(body -> configProvider
                                    .resolve(exchange)
                                    .flatMap(config -> Mono.fromCallable(() -> {
                                                AssertionRequest pending = PasskeyService.parseAssertionRequest(pendingJson);
                                                return passkeyService.finishAssertion(config, pending, body);
                                            })
                                            .subscribeOn(Schedulers.boundedElastic())))
                            .flatMap(outcome -> completeLogin(exchange, outcome, rememberMe))
                            .flatMap(redirect -> ServerResponse.ok()
                                    .contentType(APPLICATION_JSON)
                                    .bodyValue(Map.of("success", true, "redirect", redirect)));
                })
                .onErrorResume(this::errorResponse);
    }

    private Mono<String> completeLogin(ServerWebExchange exchange, PasskeyService.AssertionOutcome outcome, boolean rememberMe) {
        String username = outcome.username();
        return userDetailsService
                .findByUsername(username)
                .switchIfEmpty(Mono.error(new PasskeyException(
                        HttpStatus.UNAUTHORIZED, "account-not-found", "绑定的账号不存在或已被删除。")))
                .flatMap(userDetails -> checkAccountStatus(userDetails).thenReturn(userDetails))
                .flatMap(userDetails -> {
                    var authentication = UsernamePasswordAuthenticationToken.authenticated(
                            userDetails, userDetails.getPassword(), userDetails.getAuthorities());

                    if (TwoFactorSupport.isEnabled(userDetails)) {
                        // Fail-closed: when 2FA is enabled but the challenge cannot be created,
                        // beginChallenge throws and the login is not completed.
                        Authentication twoFactor = TwoFactorSupport.beginChallenge(authentication);
                        return exchange.getSession()
                                .flatMap(WebSession::changeSessionId)
                                .then(exchange.getSession()
                                        .doOnNext(session -> saveRememberMeChoice(session, rememberMe)))
                                .then(saveSecurityContext(exchange, twoFactor))
                                .thenReturn(TWO_FACTOR_REDIRECT);
                    }

                    return exchange.getSession()
                            .flatMap(WebSession::changeSessionId)
                            .then(saveSecurityContext(exchange, authentication))
                            .then(Mono.defer(() -> loginHandlerEnhancer.onLoginSuccess(exchange, authentication))
                                    .contextWrite(ReactiveSecurityContextHolder.withAuthentication(authentication)))
                            .then(serverRequestCache
                                    .getRedirectUri(exchange)
                                    .map(URI::toString)
                                    .filter(PasskeyEndpoint::isSafeRedirect)
                                    .defaultIfEmpty(DEFAULT_REDIRECT));
                });
    }

    private static void saveRememberMeChoice(WebSession session, boolean rememberMe) {
        var attributes = session.getAttributes();
        if (rememberMe) {
            attributes.put(SESSION_REMEMBER_ME, "true");
        } else {
            attributes.remove(SESSION_REMEMBER_ME);
        }
    }

    private Mono<Void> saveSecurityContext(ServerWebExchange exchange, Authentication authentication) {
        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        return securityContextRepository.save(exchange, context);
    }

    private static Mono<Void> checkAccountStatus(UserDetails user) {
        if (!user.isAccountNonLocked()) {
            return Mono.error(new PasskeyException(HttpStatus.FORBIDDEN, "account-locked", "账号已被锁定，无法登录。"));
        }
        if (!user.isEnabled()) {
            return Mono.error(new PasskeyException(HttpStatus.FORBIDDEN, "account-disabled", "账号已被禁用，无法登录。"));
        }
        if (!user.isAccountNonExpired()) {
            return Mono.error(new PasskeyException(HttpStatus.FORBIDDEN, "account-expired", "账号已过期，无法登录。"));
        }
        if (!user.isCredentialsNonExpired()) {
            return Mono.error(new PasskeyException(HttpStatus.FORBIDDEN, "credentials-expired", "账号凭据已过期，无法登录。"));
        }
        return Mono.empty();
    }

    private static boolean isSafeRedirect(String uri) {
        if (!StringUtils.hasText(uri)) {
            return false;
        }
        // Only allow in-application absolute paths. Reject protocol-relative and backslash tricks.
        return uri.startsWith("/") && !uri.startsWith("//") && !uri.startsWith("/\\");
    }

    // ---------------------------------------------------------------------------------------------
    // Passkey management (authenticated user)
    // ---------------------------------------------------------------------------------------------

    private Mono<ServerResponse> createRegistrationOptions(ServerRequest request) {
        var exchange = request.exchange();
        return currentUsername()
                .flatMap(username -> userService
                        .getUser(username)
                        .map(user -> {
                            var spec = user.getSpec();
                            if (spec != null && StringUtils.hasText(spec.getDisplayName())) {
                                return spec.getDisplayName();
                            }
                            return username;
                        })
                        .defaultIfEmpty(username)
                        .flatMap(displayName -> configProvider
                                .resolve(exchange)
                                .flatMap(config -> Mono.fromCallable(() -> {
                                            var options = passkeyService.startRegistration(config, username, displayName);
                                            return new PendingRegistration(
                                                    options.toJson(), options.toCredentialsCreateJson());
                                        })
                                        .subscribeOn(Schedulers.boundedElastic()))
                                .flatMap(pending -> exchange.getSession()
                                        .doOnNext(session -> {
                                            var attributes = session.getAttributes();
                                            attributes.put(SESSION_REGISTRATION_REQUEST, pending.cachedRequestJson());
                                            attributes.put(SESSION_REGISTRATION_USERNAME, username);
                                        })
                                        .then(ServerResponse.ok()
                                                .contentType(APPLICATION_JSON)
                                                .bodyValue(pending.clientOptionsJson())))))
                .onErrorResume(this::errorResponse);
    }

    private Mono<ServerResponse> finishRegistration(ServerRequest request) {
        var exchange = request.exchange();
        String label = request.queryParam("label").orElse(null);
        return currentUsername()
                // Sudo confirmation runs before the pending challenge is consumed so Halo's sudo
                // modal can retry this exact request after the user confirms.
                .flatMap(username -> sudoGuard
                        .requireSudo(exchange, username)
                        .then(exchange.getSession().flatMap(session -> {
                            var attributes = session.getAttributes();
                            var pendingJson = (String) attributes.remove(SESSION_REGISTRATION_REQUEST);
                            var pendingUsername = (String) attributes.remove(SESSION_REGISTRATION_USERNAME);
                            if (!StringUtils.hasText(pendingJson)) {
                                return Mono.error(new PasskeyException(
                                        HttpStatus.BAD_REQUEST, "challenge-missing", "注册 challenge 已失效，请重新发起添加。"));
                            }
                            if (pendingUsername != null && !pendingUsername.equals(username)) {
                                return Mono.error(new PasskeyException(
                                        HttpStatus.BAD_REQUEST, "challenge-mismatch", "注册 challenge 与当前登录用户不匹配，请重新发起添加。"));
                            }
                            return request.bodyToMono(String.class)
                                    .filter(StringUtils::hasText)
                                    .switchIfEmpty(Mono.error(new PasskeyException(
                                            HttpStatus.BAD_REQUEST, "empty-response", "缺少通行密钥注册响应。")))
                                    .flatMap(body -> configProvider
                                            .resolve(exchange)
                                            .flatMap(config -> Mono.fromCallable(() -> {
                                                        var options = PasskeyService.parseCreationOptions(pendingJson);
                                                        return passkeyService.finishRegistration(config, options, username, label, body);
                                                    })
                                                    .subscribeOn(Schedulers.boundedElastic())))
                                    .flatMap(credential -> ServerResponse.status(HttpStatus.CREATED)
                                            .contentType(APPLICATION_JSON)
                                            .bodyValue(toView(credential)));
                        })))
                .onErrorResume(this::errorResponse);
    }

    private Mono<ServerResponse> listPasskeys(ServerRequest request) {
        return currentUsername()
                .flatMap(username -> Mono.fromCallable(() -> credentialStore.listByUsername(username))
                        .subscribeOn(Schedulers.boundedElastic()))
                .map(list -> list.stream()
                        .map(PasskeyEndpoint::toView)
                        .sorted(Comparator.comparing(
                                PasskeyView::createdAt, Comparator.nullsLast(Comparator.reverseOrder())))
                        .toList())
                .flatMap(items -> ServerResponse.ok()
                        .contentType(APPLICATION_JSON)
                        .bodyValue(Map.of("items", items)))
                .onErrorResume(this::errorResponse);
    }

    private Mono<ServerResponse> renamePasskey(ServerRequest request) {
        String name = request.pathVariable("name");
        String label = request.queryParam("label").orElse(null);
        if (!StringUtils.hasText(label) || label.trim().length() > PasskeyService.MAX_LABEL_LENGTH) {
            return errorResponse(new PasskeyException(
                    HttpStatus.BAD_REQUEST,
                    "invalid-label",
                    "通行密钥名称不能为空，且不能超过 " + PasskeyService.MAX_LABEL_LENGTH + " 个字符。"));
        }
        return currentUsername()
                .flatMap(username -> Mono.fromCallable(() -> {
                            var credential = credentialStore
                                    .get(name)
                                    .filter(candidate -> username.equals(candidate.getSpec().getUsername()))
                                    .orElseThrow(() -> new PasskeyException(
                                            HttpStatus.NOT_FOUND, "passkey-not-found", "通行密钥不存在。"));
                            credential.getSpec().setLabel(PasskeyService.sanitizeLabel(label));
                            credentialStore.update(credential);
                            return credential;
                        })
                        .subscribeOn(Schedulers.boundedElastic()))
                .flatMap(credential -> ServerResponse.ok()
                        .contentType(APPLICATION_JSON)
                        .bodyValue(toView(credential)))
                .onErrorResume(this::errorResponse);
    }

    private Mono<ServerResponse> deletePasskey(ServerRequest request) {
        String name = request.pathVariable("name");
        var exchange = request.exchange();
        return currentUsername()
                .flatMap(username -> sudoGuard
                        .requireSudo(exchange, username)
                        .then(Mono.fromCallable(() -> {
                                    var credential = credentialStore
                                            .get(name)
                                            .filter(candidate -> username.equals(candidate.getSpec().getUsername()))
                                            .orElseThrow(() -> new PasskeyException(
                                                    HttpStatus.NOT_FOUND, "passkey-not-found", "通行密钥不存在。"));
                                    credentialStore.delete(credential);
                                    return credential;
                                })
                                .subscribeOn(Schedulers.boundedElastic())))
                .then(ServerResponse.noContent().build())
                .onErrorResume(this::errorResponse);
    }

    // ---------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------

    private Mono<String> currentUsername() {
        return ReactiveSecurityContextHolder.getContext()
                .map(SecurityContext::getAuthentication)
                .filter(Authentication::isAuthenticated)
                .map(Authentication::getName)
                .filter(name -> StringUtils.hasText(name) && !ANONYMOUS_USER.equals(name))
                .switchIfEmpty(Mono.error(new PasskeyException(HttpStatus.UNAUTHORIZED, "unauthorized", "请先登录。")));
    }

    private static PasskeyView toView(PasskeyCredential credential) {
        var spec = credential.getSpec();
        return new PasskeyView(
                credential.getMetadata().getName(),
                spec.getLabel(),
                toIsoString(spec.getCreatedAt()),
                toIsoString(spec.getLastUsedAt()),
                spec.getBackupEligible(),
                spec.getBackedUp(),
                spec.getAaguid(),
                spec.getTransports() == null ? List.of() : spec.getTransports(),
                spec.getRpId());
    }

    private static String toIsoString(Long epochMillis) {
        return epochMillis == null ? null : Instant.ofEpochMilli(epochMillis).toString();
    }

    private Mono<ServerResponse> errorResponse(Throwable throwable) {
        if (throwable instanceof SudoRequiredSignal e) {
            return sudoRequiredResponse(e);
        }
        if (throwable instanceof PasskeyException e) {
            return jsonError(e.getStatus(), e.getCode(), e.getMessage());
        }
        if (throwable instanceof ServerWebInputException) {
            return jsonError(HttpStatus.BAD_REQUEST, "invalid-request", "请求无效。");
        }
        log.error("Unexpected error while processing passkey request", throwable);
        return jsonError(HttpStatus.INTERNAL_SERVER_ERROR, "internal-error", "服务器内部错误，请稍后重试。");
    }

    private static Mono<ServerResponse> sudoRequiredResponse(SudoRequiredSignal signal) {
        var body = new LinkedHashMap<String, Object>();
        body.put("type", "https://halo.run/probs/sudo-required");
        body.put("title", "Forbidden");
        body.put("status", HttpStatus.FORBIDDEN.value());
        body.put("detail", "Sudo confirmation required");
        if (StringUtils.hasText(signal.getInstance())) {
            body.put("instance", signal.getInstance());
        }
        body.put("methods", signal.getMethods());
        return ServerResponse.status(HttpStatus.FORBIDDEN)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .bodyValue(body);
    }

    private static Mono<ServerResponse> jsonError(HttpStatus status, String code, String message) {
        return ServerResponse.status(status)
                .contentType(APPLICATION_JSON)
                .bodyValue(Map.of(
                        "success",
                        false,
                        "code",
                        code == null ? "error" : code,
                        "message",
                        StringUtils.hasText(message) ? message : "操作失败，请稍后重试。"));
    }

    private record PendingAssertion(String cachedRequestJson, String clientOptionsJson) {}

    private record PendingRegistration(String cachedRequestJson, String clientOptionsJson) {}
}
