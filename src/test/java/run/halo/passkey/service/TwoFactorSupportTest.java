package run.halo.passkey.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

class TwoFactorSupportTest {

    @Test
    void shouldDetectEnabledTwoFactor() {
        assertTrue(TwoFactorSupport.isEnabled(new FakeUser(true)));
        assertFalse(TwoFactorSupport.isEnabled(new FakeUser(false)));
        assertFalse(TwoFactorSupport.isEnabled(new PlainUser()));
    }

    @Test
    void shouldFailClosedWhenTwoFactorStateCannotBeRead() {
        assertTrue(TwoFactorSupport.isEnabled(new BrokenUser()));
    }

    @Test
    void shouldFailClosedWhenChallengeCannotBeStarted() {
        // The application-module class is not on the unit-test classpath, which simulates a Halo
        // version where the internal 2FA token class is missing or renamed. Login must be rejected
        // instead of silently skipping the second factor.
        var authentication = UsernamePasswordAuthenticationToken.authenticated(
                new FakeUser(true), "n/a", List.of(new SimpleGrantedAuthority("ROLE_USER")));

        var error = assertThrows(PasskeyException.class, () -> TwoFactorSupport.beginChallenge(authentication));
        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, error.getStatus());
        assertEquals("two-factor-unavailable", error.getCode());
    }

    public static class FakeUser implements UserDetails {
        private final boolean twoFactorEnabled;

        public FakeUser(boolean twoFactorEnabled) {
            this.twoFactorEnabled = twoFactorEnabled;
        }

        public boolean isTwoFactorAuthEnabled() {
            return twoFactorEnabled;
        }

        @Override
        public List<GrantedAuthority> getAuthorities() {
            return List.of(new SimpleGrantedAuthority("ROLE_USER"));
        }

        @Override
        public String getPassword() {
            return "password";
        }

        @Override
        public String getUsername() {
            return "alice";
        }

        @Override
        public boolean isAccountNonExpired() {
            return true;
        }

        @Override
        public boolean isAccountNonLocked() {
            return true;
        }

        @Override
        public boolean isCredentialsNonExpired() {
            return true;
        }

        @Override
        public boolean isEnabled() {
            return true;
        }
    }

    public static class PlainUser extends FakeUser {
        public PlainUser() {
            super(false);
        }
    }

    public static class BrokenUser implements UserDetails {
        public boolean isTwoFactorAuthEnabled() {
            throw new IllegalStateException("broken user details");
        }

        @Override
        public List<GrantedAuthority> getAuthorities() {
            return List.of();
        }

        @Override
        public String getPassword() {
            return null;
        }

        @Override
        public String getUsername() {
            return "broken";
        }

        @Override
        public boolean isAccountNonExpired() {
            return true;
        }

        @Override
        public boolean isAccountNonLocked() {
            return true;
        }

        @Override
        public boolean isCredentialsNonExpired() {
            return true;
        }

        @Override
        public boolean isEnabled() {
            return true;
        }
    }
}
