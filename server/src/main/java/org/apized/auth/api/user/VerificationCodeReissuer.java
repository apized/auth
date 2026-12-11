package org.apized.auth.api.user;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import jakarta.transaction.Transactional;
import org.apized.auth.api.user.User;
import org.apized.auth.api.user.UserService;
import org.apized.core.ApizedConfig;
import org.apized.core.context.ApizedContext;

import java.util.UUID;

/**
 * Reissues an expired email verification code in its own committed transaction so the
 * resulting notification event is dispatched even though the triggering login request
 * still responds with 401 (verification pending).
 */
@Singleton
public class VerificationCodeReissuer {
  @Inject
  UserService userService;

  @Inject
  ApizedConfig config;

  @Transactional(Transactional.TxType.REQUIRES_NEW)
  public void reissue(User user) {
    org.apized.core.security.model.User previous = ApizedContext.getSecurity().getUser();
    org.apized.core.security.model.User principal =
      org.apized.auth.security.AuthConverter.convertAuthUserToApizedUser(user);
    principal.getInferredPermissions().add(config.getSlug() + ".user.update." + user.getId());
    try {
      ApizedContext.getSecurity().setUser(principal);
      userService.update(user.getId(), user);
    } finally {
      ApizedContext.getSecurity().setUser(previous);
    }
  }
}
