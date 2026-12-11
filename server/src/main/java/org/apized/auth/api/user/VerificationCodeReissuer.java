package org.apized.auth.api.user;

import io.micronaut.data.exceptions.OptimisticLockException;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import jakarta.transaction.Transactional;
import lombok.extern.slf4j.Slf4j;
import org.apized.auth.security.AuthConverter;
import org.apized.core.ApizedConfig;
import org.apized.core.context.ApizedContext;

/**
 * Reissues an expired email verification code in its own committed transaction so the
 * resulting notification event is dispatched even though the triggering login request
 * still responds with 401 (verification pending).
 *
 * <p>Retries optimistic-lock conflicts, because unauthenticated callers may attempt the
 * same login concurrently; two simultaneous reissues must not surface a server error.
 */
@Slf4j
@Singleton
public class VerificationCodeReissuer {
  private static final int MAX_ATTEMPTS = 3;

  @Inject
  Attempt attempt;

  public void reissue(User user) {
    for (int i = 0; i < MAX_ATTEMPTS; i++) {
      try {
        attempt.reissue(user);
        return;
      } catch (OptimisticLockException e) {
        if (i == MAX_ATTEMPTS - 1) {
          // A competing request just wrote a newer version, which is the outcome we wanted.
          log.warn("Giving up reissuing verification code for {} after {} concurrent conflicts", user.getId(), MAX_ATTEMPTS);
        }
      }
    }
  }

  @Singleton
  public static class Attempt {
    @Inject
    UserService userService;

    @Inject
    ApizedConfig config;

    @Transactional(Transactional.TxType.REQUIRES_NEW)
    public void reissue(User user) {
      org.apized.core.security.model.User previous = ApizedContext.getSecurity().getUser();
      org.apized.core.security.model.User principal = AuthConverter.convertAuthUserToApizedUser(user);
      principal.getInferredPermissions().add(config.getSlug() + ".user.update." + user.getId());
      try {
        ApizedContext.getSecurity().setUser(principal);
        userService.update(user.getId(), user);
      } finally {
        ApizedContext.getSecurity().setUser(previous);
      }
    }
  }
}
