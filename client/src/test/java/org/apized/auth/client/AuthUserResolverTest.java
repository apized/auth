package org.apized.auth.client;

import io.micronaut.http.HttpResponse;
import org.apized.core.ApizedConfig;
import org.apized.core.security.model.User;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AuthUserResolverTest {
  @Test
  void verifiesUsingTheUserCredentialInTheAuthorizationHeader() {
    AuthUserResolver resolver = new AuthUserResolver();
    resolver.config = config();
    String[] seen = new String[1];
    resolver.client = new AuthUserResolverClient() {
      @Override public User verifySession(String authorization) { seen[0] = authorization; return new User(); }
      @Override public User getUser(String authorization, String token) { throw new AssertionError("legacy token route used"); }
      @Override public User getUser(String authorization, UUID userId) { throw new AssertionError(); }
      @Override public HttpResponse<?> grantPermission(String authorization, UUID userId, String permission) { throw new AssertionError(); }
      @Override public HttpResponse<?> revokePermission(String authorization, UUID userId, String permission) { throw new AssertionError(); }
      @Override public Map<String, String> generateToken(String authorization, UUID userId) { throw new AssertionError(); }
    };

    resolver.getUser("user-token");
    assertEquals("Bearer user-token", seen[0]);
  }

  @Test
  void propagatesAuthServiceFailuresWhenResolvingUserFromToken() {
    AuthUserResolver resolver = new AuthUserResolver();
    resolver.config = config();
    resolver.client = unavailableClient();

    assertThrows(IllegalStateException.class, () -> resolver.getUser("token"));
  }

  @Test
  void propagatesAuthServiceFailuresWhenResolvingUserById() {
    AuthUserResolver resolver = new AuthUserResolver();
    resolver.config = config();
    resolver.client = unavailableClient();

    assertThrows(IllegalStateException.class, () -> resolver.getUser(UUID.randomUUID()));
  }

  private ApizedConfig config() {
    ApizedConfig config = new ApizedConfig();
    config.setToken("service-token");
    return config;
  }

  private AuthUserResolverClient unavailableClient() {
    return new AuthUserResolverClient() {
      @Override
      public User verifySession(String authorization) {
        throw new IllegalStateException("auth service unavailable");
      }

      @Override
      public User getUser(String authorization, String token) {
        throw new IllegalStateException("auth service unavailable");
      }

      @Override
      public User getUser(String authorization, UUID userId) {
        throw new IllegalStateException("auth service unavailable");
      }

      @Override public HttpResponse<?> grantPermission(String authorization, UUID userId, String permission) { throw new IllegalStateException("auth service unavailable"); }
      @Override public HttpResponse<?> revokePermission(String authorization, UUID userId, String permission) { throw new IllegalStateException("auth service unavailable"); }

      @Override
      public Map<String, String> generateToken(String authorization, UUID userId) {
        throw new IllegalStateException("auth service unavailable");
      }
    };
  }
}
