package org.apized.auth.integration

import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import io.micronaut.context.annotation.Property
import io.micronaut.http.HttpRequest
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.exceptions.HttpClientResponseException
import io.micronaut.runtime.server.EmbeddedServer
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import io.micronaut.transaction.TransactionOperations
import jakarta.inject.Inject
import org.apized.auth.api.user.UserRepository
import org.apized.auth.api.user.UserService
import org.apized.auth.api.user.permission.UserPermissionService
import org.apized.auth.security.AuthConverter
import org.apized.core.context.ApizedContext
import org.junit.jupiter.api.Test

import java.sql.Connection

import static org.junit.jupiter.api.Assertions.*

/**
 * Characterizes the deliberately independent transaction used for permission writes.
 *
 * <p>The mutation runs in REQUIRES_NEW, so it is durable even when a caller's own
 * transaction later rolls back. That is a real contract change from the previous
 * single-transaction behaviour; this test pins it so it cannot drift silently.
 */
@MicronautTest(environments = ['real-session-test'], transactional = false)
@Property(name = 'micronaut.server.port', value = '0')
@Property(name = 'endpoints.all.port', value = '0')
@Property(name = 'datasources.default.url', value = 'jdbc:tc:postgresql:16:///auth')
@Property(name = 'datasources.default.driverClassName', value = 'org.testcontainers.jdbc.ContainerDatabaseDriver')
@Property(name = 'auth.token.secret', value = 'tx-semantics-test-secret')
class PermissionTransactionSemanticsTest {
  @Inject EmbeddedServer server
  @Inject UserRepository users
  @Inject UserService userService
  @Inject UserPermissionService permissions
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

  private Set<String> permissionsOf(UUID id) {
    transactions.executeRead { status ->
      def statement = status.connection.prepareStatement('select permissions::text from "user" where id = ?')
      try {
        statement.setObject(1, id)
        def rows = statement.executeQuery()
        try {
          rows.next()
          new groovy.json.JsonSlurper().parseText(rows.getString(1)) as Set
        } finally {
          rows.close()
        }
      } finally {
        statement.close()
      }
    }
  }

  private String adminToken() {
    def admin = users.findByUsername('administrator@apized.org').orElseThrow()
    JWT.create().withIssuer('apized').withAudience('apized')
      .withSubject(admin.id.toString()).withIssuedAt(new Date(System.currentTimeMillis() - 1000))
      .withExpiresAt(new Date(System.currentTimeMillis() + 60000))
      .sign(Algorithm.HMAC256('tx-semantics-test-secret'))
  }

  private void asAdministrator(Closure body) {
    def previous = ApizedContext.getSecurity().getUser()
    def admin = users.findByUsername('administrator@apized.org').orElseThrow()
    try {
      ApizedContext.getSecurity().setUser(AuthConverter.convertAuthUserToApizedUser(admin))
      body()
    } finally {
      ApizedContext.getSecurity().setUser(previous)
    }
  }

  @Test
  void permissionGrantSurvivesACallerRollbackBecauseItCommitsIndependently() {
    UUID userId = UUID.randomUUID()
    try {
      execute('insert into "user" (id, version, name, username, password, verified, permissions) values (?, 0, ?, ?, ?, true, cast(? as jsonb))',
        [userId, 'Tx Semantics', "tx-${userId}@example.org".toString(), 'unused', '[]'])

      // Simulate a caller that performs a permission write and then rolls back its own work.
      transactions.executeWrite { status ->
        asAdministrator {
          permissions.grantPermissionTo(userId, 'auth.tx.probe')
        }
        status.setRollbackOnly()
        null
      }

      assertEquals(['auth.tx.probe'] as Set, permissionsOf(userId),
        'permission writes commit in their own transaction and are not undone by caller rollback')
    } finally {
      execute('delete from "user" where id = ?', [userId])
    }
  }
}
