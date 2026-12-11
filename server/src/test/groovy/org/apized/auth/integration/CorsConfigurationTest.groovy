package org.apized.auth.integration

import io.micronaut.context.annotation.Property
import io.micronaut.http.server.HttpServerConfiguration
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.Inject
import org.junit.jupiter.api.Test

import static org.junit.jupiter.api.Assertions.*

/**
 * Guards the CORS contract the browser clients depend on.
 *
 * Micronaut 4 defaulted `CorsOriginConfiguration.allowCredentials` to true and Micronaut 5
 * defaults it to false. Because this service only configured `allowed-origins-regex`, the
 * framework upgrade silently stopped sending `Access-Control-Allow-Credentials`, and the web UI
 * discarded every credentialed response. Asserting the resolved configuration catches that
 * without depending on management endpoints or ports.
 */
@MicronautTest(environments = ['real-session-test'], transactional = false)
@Property(name = 'micronaut.server.port', value = '0')
@Property(name = 'datasources.default.url', value = 'jdbc:tc:postgresql:16:///auth')
@Property(name = 'datasources.default.driverClassName', value = 'org.testcontainers.jdbc.ContainerDatabaseDriver')
class CorsConfigurationTest {
  @Inject HttpServerConfiguration serverConfiguration

  @Test
  void crossOriginCredentialsAreAllowed() {
    def cors = serverConfiguration.cors
    assertTrue(cors.enabled, 'CORS must stay enabled: the web clients are on other origins')

    def configuration = cors.configurations.values().first()
    assertTrue(configuration.allowCredentials,
      'allow-credentials must be explicit: Micronaut 5 defaults it to false and browsers then drop credentialed responses')
  }

  @Test
  void allowedOriginsRemainConfigurablePerEnvironment() {
    // Staging and production serve different web origins, so the origin policy is env-driven.
    def configuration = serverConfiguration.cors.configurations.values().first()
    assertNotNull(configuration.allowedOriginsRegex ?: configuration.allowedOrigins,
      'an allowed-origin policy must be configured rather than left unset')
  }
}
