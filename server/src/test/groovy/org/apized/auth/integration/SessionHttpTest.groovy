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
import jakarta.inject.Inject
import io.micronaut.transaction.TransactionOperations
import java.sql.Connection
import org.apized.auth.api.user.UserRepository
import org.apized.auth.security.DBUserResolver
import org.apized.core.security.UserResolver
import org.junit.jupiter.api.Test

import static org.junit.jupiter.api.Assertions.*

@MicronautTest(environments = ['real-session-test'], transactional = false)
@Property(name = 'micronaut.server.port', value = '0')
@Property(name = 'endpoints.all.port', value = '0')
@Property(name = 'datasources.default.url', value = 'jdbc:tc:postgresql:16:///auth')
@Property(name = 'datasources.default.driverClassName', value = 'org.testcontainers.jdbc.ContainerDatabaseDriver')
@Property(name = 'auth.token.secret', value = 'session-http-test-secret')
class SessionHttpTest {
  @Inject EmbeddedServer server
  @Inject UserResolver resolver
  @Inject UserRepository users
  @Inject TransactionOperations<Connection> transactions

  private HttpStatus status(String authorization) {
    HttpClient client = HttpClient.create(server.URL)
    try {
      def request = HttpRequest.GET('/tokens/self')
      if (authorization != null) request.header('Authorization', authorization)
      try {
        return client.toBlocking().exchange(request, Map).status()
      } catch (HttpClientResponseException e) {
        return e.status
      }
    } finally {
      client.close()
    }
  }

  private String token(Object id, long expiryMillis) {
    JWT.create().withIssuer('apized').withAudience('apized')
      .withSubject(id.toString()).withIssuedAt(new Date(System.currentTimeMillis() - 120000))
      .withExpiresAt(new Date(expiryMillis))
      .sign(Algorithm.HMAC256('session-http-test-secret'))
  }

  private void execute(String statement, List params) {
    transactions.executeWrite { status ->
      def prepared = status.connection.prepareStatement(statement)
      try {
        params.eachWithIndex { value, index -> prepared.setObject(index + 1, value) }
        prepared.executeUpdate()
      } finally {
        prepared.close()
      }
      return null
    }
  }

  @Test
  void verifiesApiKeyAndPermissionsThroughHttp() {
    UUID userId = UUID.randomUUID()
    UUID roleId = UUID.randomUUID()
    UUID emptyRoleId = UUID.randomUUID()
    UUID keyId = UUID.randomUUID()
    String secret = 'session-test-secret'
    String key = "ak_${keyId}_${secret}"
    HttpClient client = HttpClient.create(server.URL)
    try {
      execute('insert into "user" (id, version, name, username, password, verified, permissions) values (?, 0, ?, ?, ?, true, cast(? as jsonb))',
        [userId, 'Session Test', "session-${userId}@example.org".toString(), 'unused', '["auth.direct.get"]'])
      execute('insert into role (id, version, name, permissions) values (?, 0, ?, cast(? as jsonb))',
        [roleId, 'Session Test Role', '["auth.role.get"]'])
      execute('insert into role (id, version, name, permissions) values (?, 0, ?, cast(? as jsonb))',
        [emptyRoleId, 'Empty Role', '[]'])
      execute('insert into users_roles (users_id, roles_id) values (?, ?)', [userId, roleId])
      execute('insert into users_roles (users_id, roles_id) values (?, ?)', [userId, emptyRoleId])
      execute('insert into api_key (id, version, user_id, name, secret_hash) values (?, 0, ?, ?, ?)',
        [keyId, userId, 'Session Test Key', DBUserResolver.hash(secret)])

      def response = client.toBlocking().exchange(HttpRequest.GET('/tokens/self')
        .header('Authorization', 'Bearer ' + key), Map)
      assertEquals(HttpStatus.OK, response.status())
      assertEquals(userId.toString(), response.body().id.toString())
      assertEquals(['auth.direct.get'], response.body().permissions)
      assertFalse(response.body().permissions.contains('auth.role.get'))
      assertEquals(keyId.toString(), response.body().metadata.apiKeyId)
      assertEquals(HttpStatus.UNAUTHORIZED, status("Bearer ak_${keyId}_wrong"))
      assertEquals(HttpStatus.UNAUTHORIZED, status('Bearer ak_invalid_secret'))

      def roles = response.body().roles
      assertTrue(roles.every { it instanceof Map }, response.body().toString())
      def role = roles.find { it.id.toString() == roleId.toString() }
      def emptyRole = roles.find { it.id.toString() == emptyRoleId.toString() }
      assertNotNull(role)
      assertEquals(['auth.role.get'], role.permissions)
      assertNotNull(emptyRole)
      assertEquals([], emptyRole.permissions)
      execute('delete from api_key where id = ?', [keyId])
      assertEquals(HttpStatus.UNAUTHORIZED, status('Bearer ' + key))
    } finally {
      client.close()
      execute('delete from api_key where id = ?', [keyId])
      execute('delete from users_roles where users_id = ?', [userId])
      execute('delete from role where id = ?', [roleId])
      execute('delete from role where id = ?', [emptyRoleId])
      execute('delete from "user" where id = ?', [userId])
    }
  }

  @Test
  void verifiesBearerSessionsThroughRealResolver() {
    assertInstanceOf(DBUserResolver, resolver)
    def admin = users.findByUsername('administrator@apized.org').orElseThrow()
    assertEquals(HttpStatus.UNAUTHORIZED, status(null))
    assertEquals(HttpStatus.UNAUTHORIZED, status('Bearer malformed'))
    assertEquals(HttpStatus.UNAUTHORIZED, status('Basic dXNlcjpwYXNz'))
    assertEquals(HttpStatus.UNAUTHORIZED, status('Bearer ' + token(UUID.randomUUID(), System.currentTimeMillis() + 60000)))
    String wrongSignature = JWT.create().withIssuer('apized').withAudience('apized')
      .withSubject(admin.id.toString()).withExpiresAt(new Date(System.currentTimeMillis() + 60000))
      .sign(Algorithm.HMAC256('different-secret'))
    assertEquals(HttpStatus.UNAUTHORIZED, status('Bearer ' + wrongSignature))
    String wrongIssuer = JWT.create().withIssuer('other').withAudience('apized')
      .withSubject(admin.id.toString()).withExpiresAt(new Date(System.currentTimeMillis() + 60000))
      .sign(Algorithm.HMAC256('session-http-test-secret'))
    String wrongAudience = JWT.create().withIssuer('apized').withAudience('other')
      .withSubject(admin.id.toString()).withExpiresAt(new Date(System.currentTimeMillis() + 60000))
      .sign(Algorithm.HMAC256('session-http-test-secret'))
    assertEquals(HttpStatus.UNAUTHORIZED, status('Bearer ' + wrongIssuer))
    assertEquals(HttpStatus.UNAUTHORIZED, status('Bearer ' + wrongAudience))
    String missingIssuedAt = JWT.create().withIssuer('apized').withAudience('apized')
      .withSubject(admin.id.toString()).withExpiresAt(new Date(System.currentTimeMillis() + 60000))
      .sign(Algorithm.HMAC256('session-http-test-secret'))
    String missingExpiry = JWT.create().withIssuer('apized').withAudience('apized')
      .withSubject(admin.id.toString()).withIssuedAt(new Date())
      .sign(Algorithm.HMAC256('session-http-test-secret'))
    assertEquals(HttpStatus.UNAUTHORIZED, status('Bearer ' + missingIssuedAt))
    assertEquals(HttpStatus.UNAUTHORIZED, status('Bearer ' + missingExpiry))
    assertEquals(HttpStatus.UNAUTHORIZED, status('Bearer '))
    assertEquals(HttpStatus.UNAUTHORIZED, status('Bearer ' + token('not-a-uuid', System.currentTimeMillis() + 60000)))
    assertEquals(HttpStatus.UNAUTHORIZED, status('Bearer ' + token(admin.id, System.currentTimeMillis() - 60000)))

    HttpClient client = HttpClient.create(server.URL)
    try {
      def response = client.toBlocking().exchange(HttpRequest.GET('/tokens/self')
        .header('Authorization', 'Bearer ' + token(admin.id, System.currentTimeMillis() + 60000)), Map)
      assertEquals(HttpStatus.OK, response.status())
      assertEquals(admin.id.toString(), response.body().id.toString())
      assertEquals(admin.username, response.body().username)
    } finally {
      client.close()
    }
  }
}
