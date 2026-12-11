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
import org.apized.auth.integration.mocks.ESBAdapterMock
import org.apized.auth.security.BCrypt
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
class VerificationReissueHttpTest {
  @Inject EmbeddedServer server
  @Inject TransactionOperations<Connection> transactions

  private Object query(String sql, List params, boolean read = false) {
    transactions.executeWrite { tx ->
      def statement = tx.connection.prepareStatement(sql)
      try {
        params.eachWithIndex { value, i -> statement.setObject(i + 1, value) }
        if (!read) { statement.executeUpdate(); return null }
        def rows = statement.executeQuery()
        try {
          assertTrue(rows.next())
          return [code: rows.getString(1), expiry: rows.getTimestamp(2)?.toInstant()]
        } finally { rows.close() }
      } finally { statement.close() }
    }
  }

  private def post(HttpClient client, String path, Map body) {
    try { client.toBlocking().exchange(HttpRequest.POST(path, body), Map) }
    catch (HttpClientResponseException e) { e.response }
  }

  @Test
  void correctPasswordReissuesOnlyExpiredOrLegacyCodesAndDeliversEvent() {
    def client = HttpClient.create(server.URL)
    try {
      ['expired', 'legacy', 'valid'].each { kind ->
        def id = UUID.randomUUID()
        def username = "reissue-${id}@example.org".toString()
        def expiry = kind == 'legacy' ? null : Timestamp.from(Instant.now().truncatedTo(java.time.temporal.ChronoUnit.MICROS).plusSeconds(kind == 'valid' ? 600 : -60))
        query('insert into "user" (id, version, name, username, password, verified, email_verification_code, email_verification_expires_at) values (?, 0, ?, ?, ?, false, ?, ?)',
          [id, 'Verification Test', username, BCrypt.hashpw('test-password', BCrypt.gensalt()), 'OLDCODE', expiry])
        try {
          ESBAdapterMock.capturedMessages.clear()
          def wrong = post(client, '/tokens', [username: username, password: 'wrong-password'])
          assertEquals(HttpStatus.UNAUTHORIZED, wrong.status())
          assertEquals('OLDCODE', query('select email_verification_code, email_verification_expires_at from "user" where id = ?', [id], true).code)
          assertTrue(ESBAdapterMock.capturedMessages.empty)

          def response = post(client, '/tokens', [username: username, password: 'test-password'])
          assertEquals(HttpStatus.UNAUTHORIZED, response.status())
          assertEquals('Email verification pending', response.body().errors[0].message)
          def state = query('select email_verification_code, email_verification_expires_at from "user" where id = ?', [id], true)
          if (kind == 'valid') {
            assertEquals('OLDCODE', state.code)
            assertEquals(expiry.toInstant(), state.expiry)
            assertTrue(ESBAdapterMock.capturedMessages.empty)
          } else {
            assertNotEquals('OLDCODE', state.code)
            assertTrue(state.expiry.isAfter(Instant.now()))
            assertTrue(ESBAdapterMock.capturedMessages.any { it.payload.toString().contains(state.code) }, 'reissued code must reach the ESB event adapter')
            assertEquals(HttpStatus.UNAUTHORIZED, post(client, "/users/${username}/verification".toString(), [code: 'OLDCODE']).status())
            assertEquals(HttpStatus.ACCEPTED, post(client, "/users/${username}/verification".toString(), [code: state.code]).status())
          }
        } finally {
          query('delete from "user" where id = ?', [id])
        }
      }
    } finally { client.close() }
  }
}
