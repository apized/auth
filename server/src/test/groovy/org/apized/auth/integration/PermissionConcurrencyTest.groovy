package org.apized.auth.integration

import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import io.micronaut.context.annotation.Property
import io.micronaut.http.HttpRequest
import io.micronaut.http.HttpStatus
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.exceptions.HttpClientResponseException
import io.micronaut.runtime.server.EmbeddedServer
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import io.micronaut.transaction.TransactionOperations
import jakarta.inject.Inject
import org.apized.auth.api.user.UserRepository
import org.junit.jupiter.api.Test

import java.sql.Connection
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

import static org.junit.jupiter.api.Assertions.assertEquals

@MicronautTest(environments = ['real-session-test', 'permission-race-test'], transactional = false)
@Property(name = 'micronaut.server.port', value = '0')
@Property(name = 'endpoints.all.port', value = '0')
@Property(name = 'datasources.default.url', value = 'jdbc:tc:postgresql:16:///auth')
@Property(name = 'datasources.default.driverClassName', value = 'org.testcontainers.jdbc.ContainerDatabaseDriver')
@Property(name = 'auth.token.secret', value = 'permission-race-test-secret')
class PermissionConcurrencyTest {
  @Inject EmbeddedServer server
  @Inject UserRepository users
  @Inject TransactionOperations<Connection> transactions
  @Inject PermissionRaceBarrier race

  private void execute(String sql, List params) {
    transactions.executeWrite { status ->
      def statement = status.connection.prepareStatement(sql)
      try {
        params.eachWithIndex { value, index -> statement.setObject(index + 1, value) }
        statement.executeUpdate()
      } finally {
        statement.close()
      }
      null
    }
  }

  private Set<String> permissionsOf(String table, UUID id) {
    transactions.executeRead { status ->
      def statement = status.connection.prepareStatement("select permissions::text from \"${table}\" where id = ?")
      try {
        statement.setObject(1, id)
        def result = statement.executeQuery()
        try {
          if (!result.next()) throw new AssertionError("${table} disappeared")
          new groovy.json.JsonSlurper().parseText(result.getString(1)) as Set
        } finally {
          result.close()
        }
      } finally {
        statement.close()
      }
    }
  }

  private List<HttpStatus> runConcurrently(UUID target, String token, List<Map> calls) {
    def executor = Executors.newFixedThreadPool(2)
    race.target = target
    race.barrier = new CyclicBarrier(2, { race.barrier = null } as Runnable)
    try {
      def futures = calls.collect { call ->
        executor.submit({ ->
          HttpClient client = HttpClient.create(server.URL)
          try {
            def request = call.method == 'POST'
              ? HttpRequest.POST(call.path as String, '')
              : HttpRequest.DELETE(call.path as String)
            client.toBlocking().exchange(request.header('Authorization', 'Bearer ' + token)).status()
          } catch (HttpClientResponseException e) {
            e.status
          } finally {
            client.close()
          }
        } as java.util.concurrent.Callable<HttpStatus>)
      }
      futures.collect { it.get(20, TimeUnit.SECONDS) }
    } finally {
      race.barrier = null
      race.target = null
      executor.shutdownNow()
      executor.awaitTermination(15, TimeUnit.SECONDS)
    }
  }

  private String adminToken() {
    def admin = users.findByUsername('administrator@apized.org').orElseThrow()
    JWT.create().withIssuer('apized').withAudience('apized')
      .withSubject(admin.id.toString()).withIssuedAt(new Date(System.currentTimeMillis() - 1000))
      .withExpiresAt(new Date(System.currentTimeMillis() + 60000))
      .sign(Algorithm.HMAC256('permission-race-test-secret'))
  }

  @Test
  void concurrentRoleGrantsPreserveBothPermissions() {
    UUID roleId = UUID.randomUUID()
    String token = adminToken()
    try {
      execute('insert into role (id, version, name, permissions) values (?, 0, ?, cast(? as jsonb))',
        [roleId, 'Concurrent role grant', '[]'])
      def statuses = runConcurrently(roleId, token, [
        [method: 'POST', path: "/roles/${roleId}/permissions/auth.race.first"],
        [method: 'POST', path: "/roles/${roleId}/permissions/auth.race.second"]
      ])
      assertEquals([HttpStatus.ACCEPTED, HttpStatus.ACCEPTED], statuses)
      assertEquals(['auth.race.first', 'auth.race.second'] as Set, permissionsOf('role', roleId))
    } finally {
      execute('delete from role where id = ?', [roleId])
    }
  }

  @Test
  void concurrentRoleRevokesRemoveBothPermissions() {
    UUID roleId = UUID.randomUUID()
    String token = adminToken()
    try {
      execute('insert into role (id, version, name, permissions) values (?, 0, ?, cast(? as jsonb))',
        [roleId, 'Concurrent role revoke', '["auth.race.first", "auth.race.second"]'])
      def statuses = runConcurrently(roleId, token, [
        [method: 'DELETE', path: "/roles/${roleId}/permissions/auth.race.first"],
        [method: 'DELETE', path: "/roles/${roleId}/permissions/auth.race.second"]
      ])
      assertEquals([HttpStatus.ACCEPTED, HttpStatus.ACCEPTED], statuses)
      assertEquals([] as Set, permissionsOf('role', roleId))
    } finally {
      execute('delete from role where id = ?', [roleId])
    }
  }

  @Test
  void concurrentUserGrantsPreserveBothPermissions() {
    UUID userId = UUID.randomUUID()
    String token = adminToken()
    try {
      execute('insert into "user" (id, version, name, username, password, verified, permissions) values (?, 0, ?, ?, ?, true, cast(? as jsonb))',
        [userId, 'Concurrent user grant', "race-${userId}@example.org".toString(), 'unused', '[]'])
      def statuses = runConcurrently(userId, token, [
        [method: 'POST', path: "/users/${userId}/permissions/auth.race.first"],
        [method: 'POST', path: "/users/${userId}/permissions/auth.race.second"]
      ])
      assertEquals([HttpStatus.ACCEPTED, HttpStatus.ACCEPTED], statuses)
      assertEquals(['auth.race.first', 'auth.race.second'] as Set, permissionsOf('user', userId))
    } finally {
      execute('delete from "user" where id = ?', [userId])
    }
  }

  @Test
  void concurrentUserRevokesRemoveBothPermissions() {
    UUID userId = UUID.randomUUID()
    String token = adminToken()
    try {
      execute('insert into "user" (id, version, name, username, password, verified, permissions) values (?, 0, ?, ?, ?, true, cast(? as jsonb))',
        [userId, 'Concurrent user revoke', "race-${userId}@example.org".toString(), 'unused', '["auth.race.first", "auth.race.second"]'])
      def statuses = runConcurrently(userId, token, [
        [method: 'DELETE', path: "/users/${userId}/permissions/auth.race.first"],
        [method: 'DELETE', path: "/users/${userId}/permissions/auth.race.second"]
      ])
      assertEquals([HttpStatus.ACCEPTED, HttpStatus.ACCEPTED], statuses)
      assertEquals([] as Set, permissionsOf('user', userId))
    } finally {
      execute('delete from "user" where id = ?', [userId])
    }
  }
}
