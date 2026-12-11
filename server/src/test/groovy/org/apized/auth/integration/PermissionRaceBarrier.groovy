package org.apized.auth.integration

import io.micronaut.context.annotation.Requires
import jakarta.annotation.PostConstruct
import jakarta.inject.Inject
import jakarta.inject.Singleton
import org.apized.auth.api.role.Role
import org.apized.core.behaviour.BehaviourHandler
import org.apized.core.behaviour.BehaviourManager
import org.apized.core.execution.Execution
import org.apized.core.model.Action
import org.apized.core.model.Layer
import org.apized.core.model.When

import java.util.concurrent.CyclicBarrier
import java.util.concurrent.TimeUnit

/** Test-only synchronization after both permission requests have read the same role. */
@Singleton
@Requires(env = 'permission-race-test')
class PermissionRaceBarrier implements BehaviourHandler<Role> {
  @Inject BehaviourManager manager
  volatile UUID target
  volatile CyclicBarrier barrier

  @PostConstruct
  void init() {
    manager.registerBehaviour(Role, Layer.SERVICE, List.of(When.AFTER), List.of(Action.GET), 0, this)
  }

  @Override
  void postGet(Execution<Role> execution, UUID id, Role output) {
    CyclicBarrier active = barrier
    if (active != null && id == target) {
      active.await(10, TimeUnit.SECONDS)
    }
  }
}
