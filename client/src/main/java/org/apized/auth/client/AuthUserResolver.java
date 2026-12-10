package org.apized.auth.client;

import io.micronaut.context.annotation.Replaces;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import lombok.SneakyThrows;
import lombok.extern.slf4j.Slf4j;
import org.apized.core.ApizedConfig;
import org.apized.core.security.MemoryUserResolver;
import org.apized.core.security.UserResolver;
import org.apized.core.security.model.User;

import java.util.Optional;
import java.util.UUID;

@Slf4j
@Singleton
@Replaces(MemoryUserResolver.class)
public class AuthUserResolver implements UserResolver {
  @Inject
  ApizedConfig config;

  @Inject
  AuthUserResolverClient client;

  @Override
  @SneakyThrows
  public User getUser(String token) {
    log.debug("Fetching user from credential");
    return client.verifySession(String.format("Bearer %s", Optional.ofNullable(token).orElse("")));
  }

  @Override
  @SneakyThrows
  public User getUser(UUID userId) {
    log.debug("Fetching user by id {}", userId);
    return client.getUser(
      String.format("Bearer %s", config.getToken()),
      Optional.ofNullable(userId).orElse(UUID.randomUUID())
    );
  }

  public void grantPermission(UUID userId, String permission) {
    client.grantPermission(String.format("Bearer %s", config.getToken()), userId, permission);
  }

  public void revokePermission(UUID userId, String permission) {
    client.revokePermission(String.format("Bearer %s", config.getToken()), userId, permission);
  }

  @Override
  @SneakyThrows
  public String generateToken(User user, boolean ignored) {
    return client.generateToken(
      String.format("Bearer %s", config.getToken()),
      user.getId()
    ).get("token");
  }
}
