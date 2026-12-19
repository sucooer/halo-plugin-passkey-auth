package run.halo.passkey.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.MalformedURLException;
import java.net.URI;
import java.net.URL;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import run.halo.passkey.service.PasskeyException;

class PasskeyConfigProviderTest {

    private static MockServerWebExchange exchange(String url) {
        return MockServerWebExchange.from(MockServerHttpRequest.get(url).build());
    }

    private static MockServerWebExchange postExchange(String url, String originHeader) {
        var builder = MockServerHttpRequest.post(url).header("Content-Type", "application/json");
        if (originHeader != null) {
            builder.header("Origin", originHeader);
        }
        return MockServerWebExchange.from(builder.build());
    }

    private static URL url(String value) {
        try {
            return URI.create(value).toURL();
        } catch (MalformedURLException e) {
            throw new IllegalArgumentException(e);
        }
    }

    @Test
    void shouldUseCurrentRequestOriginInsteadOfUnrelatedExternalUrl() {
        // Reproduces: external URL points to a public domain while the admin is testing on localhost.
        var config = PasskeyConfigProvider.build(
                PasskeySettings.empty(),
                "My Site",
                url("https://www.example.com/"),
                exchange("http://localhost:8090/login"));

        assertEquals("localhost", config.rpId());
        assertEquals("My Site", config.rpName());
        assertEquals(Set.of("http://localhost:8090"), config.origins());
    }

    @Test
    void shouldPreferBrowserOriginHeaderOverRequestHostAndExternalUrl() {
        // Reverse proxy may rewrite Host, and the configured external URL may differ. The Origin
        // header reflects the page origin the browser will enforce rp.id against.
        var config = PasskeyConfigProvider.build(
                PasskeySettings.empty(),
                "Halo",
                url("https://blog.example.com/"),
                postExchange(
                        "http://halo-internal:8090/apis/api.passkey.halo.run/v1alpha1/login-options",
                        "https://story.example.com"));

        assertEquals("story.example.com", config.rpId());
        assertEquals(Set.of("https://story.example.com"), config.origins());
    }

    @Test
    void shouldIncludeExternalOriginWhenItMatchesRpId() {
        var config = PasskeyConfigProvider.build(
                PasskeySettings.empty(),
                "Halo",
                url("https://example.com/"),
                postExchange("http://halo:8090/apis/x", "https://example.com"));

        assertEquals("example.com", config.rpId());
        assertEquals(Set.of("https://example.com"), config.origins());
    }

    @Test
    void shouldIgnoreNonHttpOriginHeaderAndFallbackToRequestUri() {
        var config = PasskeyConfigProvider.build(
                PasskeySettings.empty(),
                "Halo",
                null,
                postExchange("https://example.org/apis/x", "null"));

        assertEquals("example.org", config.rpId());
        assertEquals(Set.of("https://example.org"), config.origins());
    }

    @Test
    void shouldFallbackToRequestOriginWhenExternalUrlIsAbsent() {
        var config = PasskeyConfigProvider.build(
                null, "Halo", null, exchange("https://blog.example.org:8443/login?method=passkey"));

        assertEquals("blog.example.org", config.rpId());
        assertEquals(Set.of("https://blog.example.org:8443"), config.origins());
        assertEquals("Halo", config.rpName());
    }

    @Test
    void shouldNormalizeDefaultPorts() {
        var config = PasskeyConfigProvider.build(
                PasskeySettings.empty(),
                "Halo",
                url("http://example.com:80/"),
                exchange("http://example.com/login"));

        assertEquals(Set.of("http://example.com"), config.origins());
        assertEquals("example.com", config.rpId());
    }

    @Test
    void shouldAllowRpIdOverrideWithSubdomainOrigin() {
        var settings = new PasskeySettings("Example.COM", "Example Passkeys", null);
        var config = PasskeyConfigProvider.build(
                settings,
                "My Site",
                url("https://login.example.com/"),
                exchange("https://login.example.com/login"));

        assertEquals("example.com", config.rpId());
        assertEquals("Example Passkeys", config.rpName());
        assertEquals(Set.of("https://login.example.com"), config.origins());
    }

    @Test
    void shouldParseExtraOrigins() {
        var settings = new PasskeySettings(
                "example.com", null, "https://example.com:8443/\n https://login.example.com ,");
        var config = PasskeyConfigProvider.build(
                settings, "Halo", url("https://example.com/"), exchange("https://example.com/login"));

        assertEquals(Set.of("https://example.com", "https://example.com:8443", "https://login.example.com"), config.origins());
    }

    @Test
    void shouldIgnoreUnrelatedExtraOriginsWhenRpIdIsDerived() {
        // No explicit rpId: derived from the current origin. An extra origin on another domain
        // cannot share this credential scope, so it is ignored for this request instead of failing.
        var settings = new PasskeySettings(null, null, "https://other.example.net");
        var config = PasskeyConfigProvider.build(
                settings, "Halo", null, exchange("https://example.com/login"));

        assertEquals("example.com", config.rpId());
        assertEquals(Set.of("https://example.com"), config.origins());
    }

    @Test
    void shouldRejectExplicitRpIdMismatchingCurrentOrigin() {
        // Explicit rpId example.com but admin is visiting localhost:8090 -> clear server-side error
        // instead of the browser failing with "'rp.id' cannot be used with the current origin".
        var settings = new PasskeySettings("example.com", null, null);
        var error = assertThrows(
                PasskeyException.class,
                () -> PasskeyConfigProvider.build(
                        settings, "Halo", url("https://example.com/"), exchange("http://localhost:8090/login")));

        assertEquals("configuration-error", error.getCode());
        assertTrue(error.getMessage().contains("example.com"));
        assertTrue(error.getMessage().contains("http://localhost:8090"));
    }

    @Test
    void shouldRejectOriginWithPath() {
        var settings = new PasskeySettings(null, null, "https://example.com/path");
        var error = assertThrows(
                PasskeyException.class,
                () -> PasskeyConfigProvider.build(
                        settings, "Halo", url("https://example.com/"), exchange("https://example.com/login")));

        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, error.getStatus());
        assertEquals("configuration-error", error.getCode());
    }

    @Test
    void shouldRejectMismatchedRpId() {
        var settings = new PasskeySettings("other.com", null, null);
        var error = assertThrows(
                PasskeyException.class,
                () -> PasskeyConfigProvider.build(
                        settings, "Halo", url("https://example.com/"), exchange("https://example.com/login")));

        assertEquals("configuration-error", error.getCode());
        assertTrue(error.getMessage().contains("other.com"));
    }

    @Test
    void shouldRejectInvalidRpId() {
        var settings = new PasskeySettings("https://example.com", null, null);
        var error = assertThrows(
                PasskeyException.class,
                () -> PasskeyConfigProvider.build(
                        settings, "Halo", url("https://example.com/"), exchange("https://example.com/login")));

        assertEquals("configuration-error", error.getCode());
    }

    @Test
    void shouldRejectNonHttpOrigin() {
        var error = assertThrows(
                PasskeyException.class,
                () -> PasskeyConfigProvider.build(
                        PasskeySettings.empty(),
                        "Halo",
                        url("ftp://example.com/"),
                        exchange("https://example.com/login")));

        assertEquals("configuration-error", error.getCode());
    }

    @Test
    void shouldGenerateDeterministicUserHandle() {
        String first = PasskeyConfigProvider.userHandleForUsername("alice");
        String second = PasskeyConfigProvider.userHandleForUsername("alice");
        String other = PasskeyConfigProvider.userHandleForUsername("bob");

        assertEquals(first, second);
        assertTrue(!first.equals(other));
        assertEquals(43, first.length());
        assertTrue(first.matches("[A-Za-z0-9_-]+"));
    }
}
