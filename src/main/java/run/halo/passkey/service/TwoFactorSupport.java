package run.halo.passkey.service;

import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;

/**
 * Bridges passkey login to Halo's built-in TOTP two-factor challenge without a compile-time
 * dependency on application-module implementation classes.
 *
 * <p>Failure policy is fail-closed: when the account has two-factor authentication enabled but
 * the challenge cannot be started, the login is rejected and the user is asked to use another
 * sign-in method instead of silently bypassing the second factor.
 */
@Slf4j
public final class TwoFactorSupport {

    static final String TWO_FACTOR_AUTHENTICATION_CLASS =
            "run.halo.app.security.authentication.twofactor.TwoFactorAuthentication";

    private TwoFactorSupport() {}

    /**
     * Detect whether Halo's built-in two-factor authentication is enabled for the user.
     *
     * @return {@code true} when 2FA is enabled; also {@code true} when the state cannot be
     *         determined (fail-closed)
     */
    public static boolean isEnabled(UserDetails userDetails) {
        try {
            var method = userDetails.getClass().getMethod("isTwoFactorAuthEnabled");
            return Boolean.TRUE.equals(method.invoke(userDetails));
        } catch (NoSuchMethodException e) {
            // Halo version without the built-in two-factor capability.
            return false;
        } catch (Exception e) {
            log.warn("Failed to determine two-factor state for user {}, treating it as enabled",
                    userDetails.getUsername(), e);
            return true;
        }
    }

    /**
     * Create Halo's pending two-factor authentication token.
     *
     * @throws PasskeyException with code {@code two-factor-unavailable} when the challenge cannot
     *         be started; callers must not complete the login in that case
     */
    public static Authentication beginChallenge(Authentication authentication) {
        try {
            Class<?> clazz = Class.forName(TWO_FACTOR_AUTHENTICATION_CLASS);
            var constructor = clazz.getConstructor(Authentication.class);
            return (Authentication) constructor.newInstance(authentication);
        } catch (ReflectiveOperationException | LinkageError e) {
            log.error("Two-factor authentication is enabled but the challenge could not be started", e);
            throw new PasskeyException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "two-factor-unavailable",
                    "该账号已启用两步验证，但暂时无法发起二次验证，请使用密码或其他登录方式。",
                    e);
        }
    }
}
