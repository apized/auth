package org.apized.auth.integration

import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import io.micronaut.context.annotation.Property
import io.micronaut.http.HttpRequest
import io.micronaut.http.HttpStatus
import io.micronaut.http.client.HttpClient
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

  @Test
  void concurrentRoleGrantsPreserveBothPermissions() {
    UUID roleId = UUID.randomUUID()
    def admin = users.findByUsername('administrator@apized.org').orElseThrow()
    String token = JWT.create().withIssuer('apized').withAudience('apized')
      .withSubject(admin.id.toString()).withIssuedAt(new Date(System.currentTimeMillis() - 1000))
      .withExpiresAt(new Date(System.currentTimeMillis() + 60000))
      .sign(Algorithm.HMAC256('permission-race-test-secret'))
    def executor = Executors.newFixedThreadPool(2)
    try {
      execute('insert into role (id, version, name, permissions) values (?, 0, ?, cast(? as jsonb))',
        [roleId, 'Concurrent permission test', '[]'])
      race.target = roleId
      race.barrier = new CyclicBarrier(2, { race.barrier = null } as Runnable)
      def requests = ['auth.race.first', 'auth.race.second'].collect { permission ->
        executor.submit({ ->
          HttpClient client = HttpClient.create(server.URL)
          try {
            try {
              client.toBlocking().exchange(HttpRequest.POST("/roles/${roleId}/permissions/${permission}", '')
                .header('Authorization', 'Bearer ' + token)).status()
            } catch (io.micronaut.http.client.exceptions.HttpClientResponseException e) {
              e.status
            }
          } finally {
            client.close()
          }
        } as java.util.concurrent.Callable<HttpStatus>)
      }
      assertEquals([HttpStatus.ACCEPTED, HttpStatus.ACCEPTED], requests.collect { it.get(20, TimeUnit.SECONDS) })
      def permissions = transactions.executeRead { status ->
        def statement = status.connection.prepareStatement('select permissions::text from role where id = ?')
        try {
          statement.setObject(1, roleId)
          def result = statement.executeQuery()
          try {
            if (!result.next()) throw new AssertionError('Role disappeared')
            new groovy.json.JsonSlurper().parseText(result.getString(1)) as Set
          } finally {
            result.close()
          }
        } finally {
          statement.close()
        }
      }
      assertEquals(['auth.race.first', 'auth.race.second'] as Set, permissions)
    } finally {
      race.barrier = null
      race.target = null
      executor.shutdownNow()
      executor.awaitTermination(15, TimeUnit.SECONDS)
      execute('delete from role where id = ?', [roleId])
    }
  }
}
