package run.halo.passkey.config;

import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import run.halo.app.infra.ExternalUrlSupplier;
import run.halo.app.infra.SystemInfo;
import run.halo.app.infra.SystemInfoGetter;
import run.halo.app.plugin.ReactiveSettingFetcher;
import run.halo.passkey.service.PasskeyException;

/**
 * Resolves WebAuthn Relying Party configuration from plugin settings, the site external URL and
 * the current request.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class PasskeyConfigProvider {

    private static final Pattern RP_ID_PATTERN = Pattern.compile("^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$");
    private static final int MAX_RP_NAME_LENGTH = 64;

    private final ReactiveSettingFetcher settingFetcher;
    private final ExternalUrlSupplier externalUrlSupplier;
    private final SystemInfoGetter systemInfoGetter;

    /**
     * Resolve configuration for the current request.
     *
     * @param exchange current exchange, used as origin fallback when no external URL is configured
     * @return resolved configuration, or an error signal with {@link PasskeyException} when the
     *         configuration is invalid
     */
    public Mono<RpConfig> resolve(ServerWebExchange exchange) {
        return settingFetcher
                .fetch(PasskeySettings.GROUP, PasskeySettings.class)
                .defaultIfEmpty(PasskeySettings.empty())
                .flatMap(settings -> systemInfoGetter
                        .get()
                        .map(SystemInfo::getTitle)
                        .defaultIfEmpty("Halo")
                        .map(siteTitle -> build(settings, siteTitle, safeGetRawExternalUrl(), exchange)));
    }

    private URL safeGetRawExternalUrl() {
        try {
            return externalUrlSupplier.getRaw();
        } catch (RuntimeException e) {
            log.debug("Failed to read configured external URL, fallback to request origin", e);
            return null;
        }
    }

    static RpConfig build(
            PasskeySettings settings, String siteTitle, URL configuredExternalUrl, ServerWebExchange exchange) {
        if (settings == null) {
            settings = PasskeySettings.empty();
        }
        // WebAuthn requires rp.id to be equal to or a registrable suffix of the browser's current
        // origin. The Origin header (always sent on our POST API calls) or the request URI reflects
        // the origin the browser is actually using, which may legitimately differ from the
        // configured external URL (e.g. local testing, reverse proxy host rewrite, multiple hosts).
        String effectiveOrigin = resolveEffectiveOrigin(exchange);
        String effectiveHost = URI.create(effectiveOrigin).getHost();
        boolean rpIdConfigured = StringUtils.hasText(settings.rpId());
        String rpId = normalizeRpId(settings.rpId(), effectiveHost);

        Set<String> origins = new LinkedHashSet<>();
        origins.add(effectiveOrigin);

        if (configuredExternalUrl != null) {
            String externalOrigin = toOrigin(URI.create(configuredExternalUrl.toString()), "站点外部访问地址");
            if (isValidRpIdForHost(rpId, URI.create(externalOrigin).getHost())) {
                origins.add(externalOrigin);
            } else if (rpIdConfigured) {
                throw configurationError("RP ID（%s）与站点外部访问地址对应的来源（%s）不匹配，请检查插件设置中的 RP ID 或站点的外部访问地址。"
                        .formatted(rpId, externalOrigin));
            } else {
                log.debug(
                        "Ignore configured external origin {} for this request because it does not match derived RP ID {}",
                        externalOrigin,
                        rpId);
            }
        }

        for (String extraOrigin : parseExtraOrigins(settings.origins())) {
            if (isValidRpIdForHost(rpId, URI.create(extraOrigin).getHost())) {
                origins.add(extraOrigin);
            } else if (rpIdConfigured) {
                throw configurationError("RP ID（%s）与额外的允许来源（%s）不匹配，请检查插件设置。"
                        .formatted(rpId, extraOrigin));
            } else {
                log.debug(
                        "Ignore extra origin {} for this request because it does not match derived RP ID {}",
                        extraOrigin,
                        rpId);
            }
        }

        for (String origin : origins) {
            String host = URI.create(origin).getHost();
            if (!isValidRpIdForHost(rpId, host)) {
                throw configurationError("RP ID（%s）与当前访问来源（%s）不匹配：请清除插件设置中不适用于当前域名的 RP ID，或在当前域名下重新绑定通行密钥。"
                        .formatted(rpId, origin));
            }
        }

        String rpName = StringUtils.hasText(settings.rpName()) ? settings.rpName().trim() : siteTitle;
        if (!StringUtils.hasText(rpName)) {
            rpName = "Halo";
        }
        if (rpName.length() > MAX_RP_NAME_LENGTH) {
            rpName = rpName.substring(0, MAX_RP_NAME_LENGTH);
        }
        return new RpConfig(rpId, rpName, Set.copyOf(origins));
    }

    /**
     * Resolve the origin the browser page is actually served from. The {@code Origin} request
     * header is authoritative for browser requests and is not affected by reverse proxy host
     * rewriting, so prefer it and fall back to the request URI.
     */
    private static String resolveEffectiveOrigin(ServerWebExchange exchange) {
        String originHeader = exchange.getRequest().getHeaders().getFirst("Origin");
        if (StringUtils.hasText(originHeader)) {
            String candidate = originHeader.trim();
            if (!"null".equalsIgnoreCase(candidate)) {
                try {
                    URI uri = URI.create(candidate);
                    String scheme = uri.getScheme();
                    String path = uri.getPath();
                    boolean httpScheme = "http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme);
                    boolean noExtraParts = uri.getQuery() == null
                            && uri.getFragment() == null
                            && (!StringUtils.hasText(path) || "/".equals(path));
                    if (httpScheme && noExtraParts) {
                        return toOrigin(uri, "请求来源（Origin）");
                    }
                } catch (IllegalArgumentException e) {
                    log.debug("Ignore malformed Origin header {}", candidate);
                }
            }
        }
        return toOrigin(exchange.getRequest().getURI(), "当前请求地址");
    }

    private static String normalizeRpId(String configuredRpId, String fallbackHost) {
        String rpId;
        if (StringUtils.hasText(configuredRpId)) {
            rpId = configuredRpId.trim().toLowerCase(Locale.ROOT);
        } else {
            rpId = fallbackHost == null ? "" : fallbackHost.toLowerCase(Locale.ROOT);
        }
        // strip trailing dot of FQDN
        while (rpId.endsWith(".")) {
            rpId = rpId.substring(0, rpId.length() - 1);
        }
        if (!StringUtils.hasText(rpId) || !RP_ID_PATTERN.matcher(rpId).matches()) {
            throw configurationError("通行密钥配置无效：RP ID（%s）不合法。请配置站点的外部访问地址或在插件设置中指定正确的 RP ID。"
                    .formatted(rpId));
        }
        return rpId;
    }

    private static boolean isValidRpIdForHost(String rpId, String host) {
        if (!StringUtils.hasText(host)) {
            return false;
        }
        String normalizedHost = host.toLowerCase(Locale.ROOT);
        return normalizedHost.equals(rpId) || normalizedHost.endsWith("." + rpId);
    }

    private static Set<String> parseExtraOrigins(String raw) {
        Set<String> result = new LinkedHashSet<>();
        if (!StringUtils.hasText(raw)) {
            return result;
        }
        for (String line : raw.split("[\\r\\n,]+")) {
            String candidate = line.trim();
            if (candidate.isEmpty()) {
                continue;
            }
            URI uri;
            try {
                uri = URI.create(candidate);
            } catch (IllegalArgumentException e) {
                throw configurationError("额外的允许来源（%s）不是合法的 URL。".formatted(candidate));
            }
            String path = uri.getPath();
            if (StringUtils.hasText(path) && !"/".equals(path) || uri.getQuery() != null || uri.getFragment() != null) {
                throw configurationError("额外的允许来源（%s）只能包含协议、域名和端口，不能包含路径或参数。".formatted(candidate));
            }
            result.add(toOrigin(uri, "额外的允许来源"));
        }
        return result;
    }

    /**
     * Convert an absolute URI to a normalized origin string ({@code scheme://host[:port]}).
     */
    static String toOrigin(URI uri, String description) {
        String scheme = uri.getScheme();
        String host = uri.getHost();
        if (!StringUtils.hasText(scheme) || !StringUtils.hasText(host)) {
            throw configurationError("无法从%s解析出有效的来源（Origin），请检查配置（示例：https://example.com）。"
                    .formatted(description));
        }
        scheme = scheme.toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            throw configurationError("%s的协议必须是 http 或 https。".formatted(description));
        }
        host = host.toLowerCase(Locale.ROOT);
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        int port = uri.getPort();
        boolean defaultPort = ("http".equals(scheme) && port == 80) || ("https".equals(scheme) && port == 443);
        String normalizedHost = host.contains(":") ? "[" + host + "]" : host;
        return scheme + "://" + normalizedHost + (port > 0 && !defaultPort ? ":" + port : "");
    }

    private static PasskeyException configurationError(String message) {
        return new PasskeyException(HttpStatus.SERVICE_UNAVAILABLE, "configuration-error", message);
    }

    /**
     * Compute a deterministic, non reversible user handle for a username.
     *
     * @param username Halo username
     * @return base64url encoded SHA-256 digest of the username
     */
    public static String userHandleForUsername(String username) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return Base64.getUrlEncoder()
                    .withoutPadding()
                    .encodeToString(digest.digest(username.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }
}
