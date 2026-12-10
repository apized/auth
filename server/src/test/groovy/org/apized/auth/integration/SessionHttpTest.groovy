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

  private String token(UUID id, long expiryMillis) {
    JWT.create().withIssuer('apized').withAudience('apized')
      .withSubject(id.toString()).withIssuedAt(new Date(System.currentTimeMillis() - 120000))
      .withExpiresAt(new Date(expiryMillis))
      .sign(Algorithm.HMAC256('session-http-test-secret'))
  }

  @Test
  void verifiesBearerSessionsThroughRealResolver() {
    assertInstanceOf(DBUserResolver, resolver)
    def admin = users.findByUsername('administrator@apized.org').orElseThrow()
    assertEquals(HttpStatus.UNAUTHORIZED, status(null))
    assertEquals(HttpStatus.UNAUTHORIZED, status('Bearer malformed'))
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
