package org.apized.auth.api.role.permission;

import io.micronaut.data.exceptions.OptimisticLockException;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.exceptions.HttpStatusException;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import jakarta.transaction.Transactional;
import org.apized.auth.api.role.Role;
import org.apized.auth.api.role.RoleService;
import org.apized.auth.security.AuthConverter;
import org.apized.core.context.ApizedContext;
import org.apized.core.error.exception.ForbiddenException;

import java.util.UUID;

@Singleton
public class RolePermissionService {
  private static final int MAX_ATTEMPTS = 3;

  @Inject
  RolePermissionAttempt attempt;

  public void grantPermissionTo(UUID id, String permission) {
    mutate(id, permission, true);
  }

  public void revokePermissionFrom(UUID id, String permission) {
    mutate(id, permission, false);
  }

  private void mutate(UUID id, String permission, boolean grant) {
    for (int i = 0; i < MAX_ATTEMPTS; i++) {
      try {
        attempt.mutate(id, permission, grant);
        return;
      } catch (OptimisticLockException e) {
        if (i == MAX_ATTEMPTS - 1) {
          throw new HttpStatusException(HttpStatus.CONFLICT, "Concurrent permission update; please retry");
        }
      }
    }
  }

  @Singleton
  public static class RolePermissionAttempt {
    @Inject
    RoleService roleService;

    @Transactional(Transactional.TxType.REQUIRES_NEW)
    public void mutate(UUID id, String permission, boolean grant) {
      String action = grant ? "grant" : "revoke";
      if (!ApizedContext.getSecurity().getUser().isAllowed(permission)) {
        throw new ForbiddenException("Not allowed to " + action + " permission " + permission, permission);
      }
      Role instance = roleService.get(id);
      if (grant) {
        if (!AuthConverter.convertAuthRoleToApizedRole(instance).isAllowed(permission)) {
          instance.getPermissions().add(permission);
          roleService.update(id, instance);
        }
      } else {
        instance.getPermissions().removeIf(it -> it.equals(permission) || it.startsWith(permission + "."));
        roleService.update(id, instance);
      }
    }
  }
}
