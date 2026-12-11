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
import org.apized.auth.security.BCrypt
import org.junit.jupiter.api.Test

import java.sql.Connection
import java.sql.Timestamp
import java.time.Instant
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

import static org.junit.jupiter.api.Assertions.*

@MicronautTest(environments = ['real-session-test'], transactional = false)
@Property(name = 'micronaut.server.port', value = '0')
@Property(name = 'endpoints.all.port', value = '0')
@Property(name = 'datasources.default.url', value = 'jdbc:tc:postgresql:16:///auth')
@Property(name = 'datasources.default.driverClassName', value = 'org.testcontainers.jdbc.ContainerDatabaseDriver')
class VerificationReissueRaceTest {
  @Inject EmbeddedServer server
  @Inject TransactionOperations<Connection> transactions

  private void execute(String sql, List params) {
    transactions.executeWrite { tx ->
      def statement = tx.connection.prepareStatement(sql)
      try {
        params.eachWithIndex { value, i -> statement.setObject(i + 1, value) }
        statement.executeUpdate()
      } finally {
        statement.close()
      }
      null
    }
  }

  private Map<String, Object> state(UUID id) {
    transactions.executeWrite { tx ->
      def statement = tx.connection.prepareStatement('select email_verification_code, email_verification_expires_at from "user" where id = ?')
      try {
        statement.setObject(1, id)
        def rows = statement.executeQuery()
        try {
          rows.next()
          [code: rows.getString(1), expiry: rows.getTimestamp(2)?.toInstant()]
        } finally {
          rows.close()
        }
      } finally {
        statement.close()
      }
    }
  }

  @Test
  void concurrentLoginsForTheSameUnverifiedUserNeverFailWithServerError() {
    UUID id = UUID.randomUUID()
    String username = "reissue-race-${id}@example.org".toString()
    execute('insert into "user" (id, version, name, username, password, verified, email_verification_code, email_verification_expires_at) values (?, 0, ?, ?, ?, false, ?, ?)',
      [id, 'Reissue Race', username, BCrypt.hashpw('test-password', BCrypt.gensalt()),
       'LEGACYCODE', Timestamp.from(Instant.now().minusSeconds(60))])
    def executor = Executors.newFixedThreadPool(2)
    try {
      def futures = (1..2).collect {
        executor.submit({ ->
          HttpClient client = HttpClient.create(server.URL)
          try {
            try {
              client.toBlocking().exchange(HttpRequest.POST('/tokens', [username: username, password: 'test-password'])).status()
            } catch (HttpClientResponseException e) {
              e.status
            }
          } finally {
            client.close()
          }
        } as java.util.concurrent.Callable<HttpStatus>)
      }
      def statuses = futures.collect { it.get(30, TimeUnit.SECONDS) }

      // Both attempts must stay a clean "verification pending" rejection, never a 500.
      assertEquals([HttpStatus.UNAUTHORIZED, HttpStatus.UNAUTHORIZED], statuses)
      def after = state(id)
      assertNotEquals('LEGACYCODE', after.code)
      assertTrue((after.expiry as Instant).isAfter(Instant.now()), 'a usable code must remain after concurrent logins')

      // The surviving code must actually verify the account.
      HttpClient client = HttpClient.create(server.URL)
      try {
        def verified = client.toBlocking().exchange(
          HttpRequest.POST("/users/${username}/verification".toString(), [code: after.code]), Map)
        assertEquals(HttpStatus.ACCEPTED, verified.status())
      } finally {
        client.close()
      }
    } finally {
      executor.shutdownNow()
      executor.awaitTermination(15, TimeUnit.SECONDS)
      execute('delete from "user" where id = ?', [id])
    }
  }
}
