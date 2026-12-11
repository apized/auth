package org.apized.auth.integration.mocks

import io.micronaut.context.annotation.Replaces
import io.micronaut.context.annotation.Requires
import io.micronaut.data.exceptions.OptimisticLockException
import jakarta.inject.Singleton
import org.apized.auth.api.role.permission.RolePermissionService
import org.apized.auth.api.user.permission.UserPermissionService

import java.util.concurrent.atomic.AtomicInteger

/**
 * Test-only attempts that always lose the optimistic-lock race, so the bounded retry
 * exhausts and the services must surface a conflict instead of a generic 500.
 */
class PermissionConflictMocks {
  static final AtomicInteger roleAttempts = new AtomicInteger()
  static final AtomicInteger userAttempts = new AtomicInteger()

  @Singleton
  @Requires(env = 'permission-conflict-test')
  @Replaces(RolePermissionService.RolePermissionAttempt)
  static class FailingRoleAttempt extends RolePermissionService.RolePermissionAttempt {
    @Override
    void mutate(UUID id, String permission, boolean grant) {
      roleAttempts.incrementAndGet()
      throw new OptimisticLockException('simulated concurrent modification')
    }
  }

  @Singleton
  @Requires(env = 'permission-conflict-test')
  @Replaces(UserPermissionService.UserPermissionAttempt)
  static class FailingUserAttempt extends UserPermissionService.UserPermissionAttempt {
    @Override
    void mutate(UUID id, String permission, boolean grant) {
      userAttempts.incrementAndGet()
      throw new OptimisticLockException('simulated concurrent modification')
    }
  }
}
