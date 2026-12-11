package org.apized.auth.integration

import io.micronaut.context.annotation.Property
import io.micronaut.http.HttpRequest
import io.micronaut.http.HttpStatus
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.exceptions.HttpClientResponseException
import io.micronaut.runtime.server.EmbeddedServer
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import io.micronaut.transaction.TransactionOperations
import jakarta.inject.Inject
import org.junit.jupiter.api.Test

import java.sql.Connection
import java.sql.Timestamp
import java.time.Instant

import static org.junit.jupiter.api.Assertions.*

@MicronautTest(environments = ['real-session-test'], transactional = false)
@Property(name = 'micronaut.server.port', value = '0')
@Property(name = 'endpoints.all.port', value = '0')
@Property(name = 'datasources.default.url', value = 'jdbc:tc:postgresql:16:///auth')
@Property(name = 'datasources.default.driverClassName', value = 'org.testcontainers.jdbc.ContainerDatabaseDriver')
class RecoveryExpiryHttpTest {
  @Inject EmbeddedServer server
  @Inject TransactionOperations<Connection> transactions

  private void execute(String sql, List params) {
    transactions.executeWrite { status ->
      def statement = status.connection.prepareStatement(sql)
      try {
        params.eachWithIndex { value, i -> statement.setObject(i + 1, value) }
        statement.executeUpdate()
      } finally { statement.close() }
      null
    }
  }

  private HttpStatus post(HttpClient client, String path, Map body) {
    try { client.toBlocking().exchange(HttpRequest.POST(path, body), Map).status() }
    catch (HttpClientResponseException e) { e.status }
  }

  @Test
  void rejectsExpiredAndLegacyCodesAndConsumesValidCodes() {
    def client = HttpClient.create(server.URL)
    try {
      ['expired', 'legacy', 'valid'].each { kind ->
        def username = "recovery-${kind}-${UUID.randomUUID()}@example.org".toString()
        def expiry = kind == 'legacy' ? null : Timestamp.from(Instant.now().plusSeconds(kind == 'valid' ? 600 : -60))
        execute('insert into "user" (id, version, name, username, password, verified, email_verification_code, email_verification_expires_at, password_reset_code, password_reset_expires_at) values (?, 0, ?, ?, ?, false, ?, ?, ?, ?)',
          [UUID.randomUUID(), 'Recovery Test', username, 'unused', 'EMAILCODE', expiry, 'RESETCODE', expiry])
        def emailPath = "/users/${username}/verification".toString()
        def passwordPath = "/users/${username}/password".toString()
        def expected = kind == 'valid' ? HttpStatus.ACCEPTED : HttpStatus.UNAUTHORIZED
        assertEquals(expected, post(client, emailPath, [code: 'EMAILCODE']))
        assertEquals(expected, post(client, passwordPath, [code: 'RESETCODE', password: 'new-password']))
        if (kind == 'valid') {
          assertEquals(HttpStatus.UNAUTHORIZED, post(client, emailPath, [code: 'EMAILCODE']))
          assertEquals(HttpStatus.UNAUTHORIZED, post(client, passwordPath, [code: 'RESETCODE', password: 'new-password']))
        }
      }
    } finally { client.close() }
  }

  @Test
  void treatsAnAlreadyElapsedExpiryAsInvalidAtTheBoundary() {
    def client = HttpClient.create(server.URL)
    try {
      // An expiry in the past by a single second is already invalid; only a strictly future
      // expiry may be accepted, so a code cannot be used "at" its expiry instant.
      def username = "recovery-boundary-${UUID.randomUUID()}@example.org".toString()
      def past = Timestamp.from(Instant.now().minusSeconds(1))
      execute('insert into "user" (id, version, name, username, password, verified, email_verification_code, email_verification_expires_at, password_reset_code, password_reset_expires_at) values (?, 0, ?, ?, ?, false, ?, ?, ?, ?)',
        [UUID.randomUUID(), 'Recovery Boundary', username, 'unused', 'EMAILCODE', past, 'RESETCODE', past])

      assertEquals(HttpStatus.UNAUTHORIZED, post(client, "/users/${username}/verification".toString(), [code: 'EMAILCODE']))
      assertEquals(HttpStatus.UNAUTHORIZED, post(client, "/users/${username}/password".toString(), [code: 'RESETCODE', password: 'new-password']))

      // The same codes become usable once given a future expiry.
      def future = Timestamp.from(Instant.now().plusSeconds(1))
      execute('update "user" set email_verification_expires_at = ?, password_reset_expires_at = ? where username = ?',
        [future, future, username])
      assertEquals(HttpStatus.ACCEPTED, post(client, "/users/${username}/verification".toString(), [code: 'EMAILCODE']))
      assertEquals(HttpStatus.ACCEPTED, post(client, "/users/${username}/password".toString(), [code: 'RESETCODE', password: 'new-password']))
    } finally { client.close() }
  }
}
