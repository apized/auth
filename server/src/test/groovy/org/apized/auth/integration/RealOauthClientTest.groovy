package org.apized.auth.integration

import com.sun.net.httpserver.HttpServer
import io.micronaut.context.annotation.Property
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import io.micronaut.transaction.TransactionOperations
import jakarta.inject.Inject
import org.apized.auth.api.oauth.Oauth
import org.apized.auth.api.user.UserRepository
import org.apized.auth.oauth.AuthOauthClient
import org.apized.auth.oauth.OauthClient
import org.apized.auth.oauth.OauthProvider
import org.apized.auth.security.DBUserResolver
import org.junit.jupiter.api.Test

import java.sql.Connection
import java.util.concurrent.CopyOnWriteArrayList

import static org.junit.jupiter.api.Assertions.*

@MicronautTest(environments = ['real-session-test'], transactional = false)
@Property(name = 'micronaut.server.port', value = '0')
@Property(name = 'endpoints.all.port', value = '0')
@Property(name = 'datasources.default.url', value = 'jdbc:tc:postgresql:16:///auth')
@Property(name = 'datasources.default.driverClassName', value = 'org.testcontainers.jdbc.ContainerDatabaseDriver')
class RealOauthClientTest {
  @Inject OauthClient client
  @Inject UserRepository users
  @Inject DBUserResolver resolver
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

  @Test
  void exchangesCodeAndFindsOrCreatesUserAgainstLocalProvider() {
    assertInstanceOf(AuthOauthClient, client)
    String email = "oauth-${UUID.randomUUID()}@example.org".toString()
    List<String> requests = new CopyOnWriteArrayList<>()
    HttpServer provider = HttpServer.create(new InetSocketAddress('127.0.0.1', 0), 0)
    provider.createContext('/token') { exchange ->
      requests.add("${exchange.requestMethod} ${exchange.requestURI}".toString())
      byte[] body = '{"access_token":"local-token"}'.getBytes('UTF-8')
      exchange.sendResponseHeaders(200, body.length)
      exchange.responseBody.withCloseable { it.write(body) }
    }
    provider.createContext('/user') { exchange ->
      requests.add("${exchange.requestMethod} ${exchange.requestURI}".toString())
      byte[] body = "{\"name\":\"OAuth Test\",\"email\":\"${email.toUpperCase()}\"}".getBytes('UTF-8')
      exchange.sendResponseHeaders(200, body.length)
      exchange.responseBody.withCloseable { it.write(body) }
    }
    provider.start()
    def oauth = new LocalOauth(base: "http://127.0.0.1:${provider.address.port}".toString(), provider: OauthProvider.Google, clientId: 'test-client', clientSecret: 'test-secret')
    try {
      def created = client.getUser(oauth, 'first-code', [:], 'http://localhost/callback')
      assertEquals(email, created.username)
      assertTrue(created.verified)
      assertEquals('OAuth Test', created.name)
      def persisted = users.findByUsername(email).orElseThrow()
      assertEquals(created.id, persisted.id)
      assertTrue(persisted.roles.any { it.id == resolver.defaultRole.id })

      def existing = client.getUser(oauth, 'second-code', [:], 'http://localhost/callback')
      assertEquals(created.id, existing.id)
      assertEquals(4, requests.size())
      assertTrue(requests[0].startsWith('POST /token?'))
      assertTrue(requests[0].contains('code=first-code'))
      assertTrue(requests[1].contains('access_token=local-token'))
    } finally {
      provider.stop(0)
      def user = users.findByUsername(email)
      if (user.present) {
        execute('delete from users_roles where users_id = ?', [user.get().id])
        execute('delete from "user" where id = ?', [user.get().id])
      }
    }
  }

  @Test
  void rejectsUnparseableProviderDenial() {
    HttpServer provider = HttpServer.create(new InetSocketAddress('127.0.0.1', 0), 0)
    provider.createContext('/token') { exchange ->
      byte[] body = 'access denied'.getBytes('UTF-8')
      exchange.sendResponseHeaders(403, body.length)
      exchange.responseBody.withCloseable { it.write(body) }
    }
    provider.start()
    def oauth = new LocalOauth(base: "http://127.0.0.1:${provider.address.port}".toString(), provider: OauthProvider.Google, clientId: 'test-client', clientSecret: 'test-secret')
    try {
      assertThrows(Exception) { client.getUser(oauth, 'denied', [:], 'http://localhost/callback') }
    } finally {
      provider.stop(0)
    }
  }

  @Test
  void rejectsJsonTokenEndpointDenialWithoutRequestingUserInfo() {
    String email = "oauth-denied-${UUID.randomUUID()}@example.org".toString()
    List<String> requests = new CopyOnWriteArrayList<>()
    HttpServer provider = HttpServer.create(new InetSocketAddress('127.0.0.1', 0), 0)
    provider.createContext('/token') { exchange ->
      requests.add('/token')
      byte[] body = '{"access_token":"attacker-token","error":"access_denied"}'.getBytes('UTF-8')
      exchange.sendResponseHeaders(403, body.length)
      exchange.responseBody.withCloseable { it.write(body) }
    }
    provider.createContext('/user') { exchange ->
      requests.add('/user')
      byte[] body = "{\"name\":\"Denied\",\"email\":\"${email}\"}".getBytes('UTF-8')
      exchange.sendResponseHeaders(200, body.length)
      exchange.responseBody.withCloseable { it.write(body) }
    }
    provider.start()
    def oauth = new LocalOauth(base: "http://127.0.0.1:${provider.address.port}".toString(), provider: OauthProvider.Google, clientId: 'test-client', clientSecret: 'test-secret')
    try {
      assertThrows(Exception) { client.getUser(oauth, 'denied', [:], 'http://localhost/callback') }
      assertEquals(['/token'], requests)
      assertFalse(users.findByUsername(email).present)
    } finally {
      provider.stop(0)
      deleteUserIfPresent(email)
    }
  }

  @Test
  void rejectsJsonUserInfoEndpointDenialWithoutCreatingUser() {
    String email = "oauth-denied-${UUID.randomUUID()}@example.org".toString()
    HttpServer provider = HttpServer.create(new InetSocketAddress('127.0.0.1', 0), 0)
    provider.createContext('/token') { exchange ->
      byte[] body = '{"access_token":"local-token"}'.getBytes('UTF-8')
      exchange.sendResponseHeaders(200, body.length)
      exchange.responseBody.withCloseable { it.write(body) }
    }
    provider.createContext('/user') { exchange ->
      byte[] body = "{\"error\":\"access_denied\",\"name\":\"Denied\",\"email\":\"${email}\"}".getBytes('UTF-8')
      exchange.sendResponseHeaders(403, body.length)
      exchange.responseBody.withCloseable { it.write(body) }
    }
    provider.start()
    def oauth = new LocalOauth(base: "http://127.0.0.1:${provider.address.port}".toString(), provider: OauthProvider.Google, clientId: 'test-client', clientSecret: 'test-secret')
    try {
      assertThrows(Exception) { client.getUser(oauth, 'denied', [:], 'http://localhost/callback') }
      assertFalse(users.findByUsername(email).present)
    } finally {
      provider.stop(0)
      deleteUserIfPresent(email)
    }
  }

  @Test
  void rejectsMissingTokenAndInvalidProfilesBeforeProvisioning() {
    String email = "oauth-invalid-${UUID.randomUUID()}@example.org".toString()
    def tokenBody = new java.util.concurrent.atomic.AtomicReference<String>('{}')
    def userBody = new java.util.concurrent.atomic.AtomicReference<String>('{}')
    def userRequests = new java.util.concurrent.atomic.AtomicInteger()
    HttpServer provider = HttpServer.create(new InetSocketAddress('127.0.0.1', 0), 0)
    provider.createContext('/token') { exchange ->
      byte[] body = tokenBody.get().getBytes('UTF-8')
      exchange.sendResponseHeaders(200, body.length)
      exchange.responseBody.withCloseable { it.write(body) }
    }
    provider.createContext('/user') { exchange ->
      userRequests.incrementAndGet()
      byte[] body = userBody.get().getBytes('UTF-8')
      exchange.sendResponseHeaders(200, body.length)
      exchange.responseBody.withCloseable { it.write(body) }
    }
    provider.start()
    def oauth = new LocalOauth(base: "http://127.0.0.1:${provider.address.port}".toString(), provider: OauthProvider.Google, clientId: 'test-client', clientSecret: 'test-secret')
    try {
      assertThrows(IllegalStateException) { client.getUser(oauth, 'code', [:], 'http://localhost/callback') }
      assertEquals(0, userRequests.get())
      tokenBody.set('{"access_token":"local-token"}')
      ['{}', '{"name":"Test","email":"not-an-email"}', "{\"email\":\"${email}\"}"].each { payload ->
        userBody.set(payload.toString())
        assertThrows(IllegalStateException) { client.getUser(oauth, 'code', [:], 'http://localhost/callback') }
      }
      assertFalse(users.findByUsername(email).present)
    } finally {
      provider.stop(0)
      deleteUserIfPresent(email)
    }
  }

  private void deleteUserIfPresent(String email) {
    def user = users.findByUsername(email)
    if (user.present) {
      execute('delete from users_roles where users_id = ?', [user.get().id])
      execute('delete from "user" where id = ?', [user.get().id])
    }
  }

  private static class LocalOauth extends Oauth {
    String base
    @Override String getAccessTokenUrl() { "${base}/token?client_id={client_id}&client_secret={client_secret}" }
    @Override String getUserUrl() { "${base}/user?access_token={token}" }
  }
}
