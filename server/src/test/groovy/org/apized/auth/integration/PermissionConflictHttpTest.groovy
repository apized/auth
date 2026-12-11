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
import org.apized.auth.integration.mocks.PermissionConflictMocks
import org.junit.jupiter.api.Test

import java.sql.Connection

import static org.junit.jupiter.api.Assertions.assertEquals

@MicronautTest(environments = ['real-session-test', 'permission-conflict-test'], transactional = false)
@Property(name = 'micronaut.server.port', value = '0')
@Property(name = 'endpoints.all.port', value = '0')
@Property(name = 'datasources.default.url', value = 'jdbc:tc:postgresql:16:///auth')
@Property(name = 'datasources.default.driverClassName', value = 'org.testcontainers.jdbc.ContainerDatabaseDriver')
@Property(name = 'auth.token.secret', value = 'permission-conflict-test-secret')
class PermissionConflictHttpTest {
  @Inject EmbeddedServer server
  @Inject UserRepository users
  @Inject TransactionOperations<Connection> transactions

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

  private String adminToken() {
    def admin = users.findByUsername('administrator@apized.org').orElseThrow()
    JWT.create().withIssuer('apized').withAudience('apized')
      .withSubject(admin.id.toString()).withIssuedAt(new Date(System.currentTimeMillis() - 1000))
      .withExpiresAt(new Date(System.currentTimeMillis() + 60000))
      .sign(Algorithm.HMAC256('permission-conflict-test-secret'))
  }

  private HttpStatus attempt(HttpClient client, String method, String path, String token) {
    try {
      def request = method == 'POST' ? HttpRequest.POST(path, '') : HttpRequest.DELETE(path)
      client.toBlocking().exchange(request.header('Authorization', 'Bearer ' + token)).status()
    } catch (HttpClientResponseException e) {
      e.status
    }
  }

  @Test
  void exhaustedPermissionRetriesSurfaceConflictNotServerError() {
    UUID roleId = UUID.randomUUID()
    UUID userId = UUID.randomUUID()
    String token = adminToken()
    def client = HttpClient.create(server.URL)
    try {
      execute('insert into role (id, version, name, permissions) values (?, 0, ?, cast(? as jsonb))',
        [roleId, 'Conflict role', '[]'])
      execute('insert into "user" (id, version, name, username, password, verified, permissions) values (?, 0, ?, ?, ?, true, cast(? as jsonb))',
        [userId, 'Conflict user', "conflict-${userId}@example.org".toString(), 'unused', '["auth.conflict.get"]'])

      PermissionConflictMocks.roleAttempts.set(0)
      PermissionConflictMocks.userAttempts.set(0)

      assertEquals(HttpStatus.CONFLICT, attempt(client, 'POST', "/roles/${roleId}/permissions/auth.conflict.get", token))
      assertEquals(HttpStatus.CONFLICT, attempt(client, 'DELETE', "/roles/${roleId}/permissions/auth.conflict.get", token))
      assertEquals(HttpStatus.CONFLICT, attempt(client, 'POST', "/users/${userId}/permissions/auth.conflict.get", token))
      assertEquals(HttpStatus.CONFLICT, attempt(client, 'DELETE', "/users/${userId}/permissions/auth.conflict.get", token))

      // Bounded retry must not spin: exactly three attempts per operation.
      assertEquals(6, PermissionConflictMocks.roleAttempts.get())
      assertEquals(6, PermissionConflictMocks.userAttempts.get())

      // A conflict must not be reported as success, and the target keeps its original grants.
      assertEquals(['auth.conflict.get'] as Set, permissionsOf('user', userId))
      assertEquals([] as Set, permissionsOf('role', roleId))
    } finally {
      client.close()
      execute('delete from "user" where id = ?', [userId])
      execute('delete from role where id = ?', [roleId])
    }
  }

  private Set<String> permissionsOf(String table, UUID id) {
    transactions.executeRead { status ->
      def statement = status.connection.prepareStatement("select permissions::text from \"${table}\" where id = ?")
      try {
        statement.setObject(1, id)
        def result = statement.executeQuery()
        try {
          result.next()
          new groovy.json.JsonSlurper().parseText(result.getString(1)) as Set
        } finally {
          result.close()
        }
      } finally {
        statement.close()
      }
    }
  }
}
