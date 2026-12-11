package org.apized.auth.integration

import io.micronaut.context.annotation.Property
import io.micronaut.http.server.HttpServerConfiguration
import io.micronaut.http.server.cors.CorsOriginConfiguration
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.Inject
import org.apized.auth.security.CorsOriginPolicy
import org.junit.jupiter.api.Test

import static org.junit.jupiter.api.Assertions.*

/**
 * A permissive origin policy combined with credentials lets any site read authenticated
 * responses, because the token cookie is issued SameSite=None. These checks make that
 * combination impossible to run rather than merely documented.
 */
@MicronautTest(environments = ['real-session-test'], transactional = false)
@Property(name = 'micronaut.server.port', value = '0')
@Property(name = 'datasources.default.url', value = 'jdbc:tc:postgresql:16:///auth')
@Property(name = 'datasources.default.driverClassName', value = 'org.testcontainers.jdbc.ContainerDatabaseDriver')
class CorsOriginPolicyTest {
  @Inject HttpServerConfiguration serverConfiguration

  private static HttpServerConfiguration configurationWith(String regex, boolean allowCredentials) {
    def origin = new CorsOriginConfiguration()
    origin.setAllowedOriginsRegex(regex)
    origin.setAllowCredentials(allowCredentials)
    def cors = new HttpServerConfiguration.CorsConfiguration()
    cors.setEnabled(true)
    cors.setConfigurations(Map.of('all', origin))
    def server = new HttpServerConfiguration()
    server.setCors(cors)
    server
  }

  @Test
  void theShippedConfigurationIsAccepted() {
    assertDoesNotThrow({ CorsOriginPolicy.validate(serverConfiguration) } as org.junit.jupiter.api.function.Executable)
  }

  @Test
  void aWildcardOriginWithCredentialsIsRefused() {
    def failure = assertThrows(IllegalStateException) {
      CorsOriginPolicy.validate(configurationWith('^https?://.*$', true))
    }
    assertTrue(failure.message.contains('arbitrary origins'), failure.message)
  }

  @Test
  void anUnsetOriginPolicyWithCredentialsIsRefused() {
    assertThrows(IllegalStateException) {
      CorsOriginPolicy.validate(configurationWith(null, true))
    }
  }

  @Test
  void aWildcardOriginIsRefusedEvenWithoutCredentials() {
    // Micronaut matches configurations by origin rather than by name, so a permissive entry
    // echoes allow-origin for any caller. This service has no arbitrary-origin use case.
    assertThrows(IllegalStateException) {
      CorsOriginPolicy.validate(configurationWith('^https?://.*$', false))
    }
  }

  @Test
  void aRestrictedOriginWithCredentialsIsAllowed() {
    assertDoesNotThrow({ CorsOriginPolicy.validate(configurationWith('^https://auth-web[.]example[.]org$', true)) } as org.junit.jupiter.api.function.Executable)
  }

  @Test
  void theDefaultPolicyDoesNotTrustArbitraryOrigins() {
    String regex = serverConfiguration.cors.configurations.values().first().allowedOriginsRegex.orElse(null)
    def pattern = java.util.regex.Pattern.compile(regex)
    assertTrue(pattern.matcher('https://auth-web.apized.org').matches(), "expected the app's own web origin: ${regex}")
    assertFalse(pattern.matcher('https://example.com').matches(), "arbitrary origins must not match: ${regex}")
    assertFalse(pattern.matcher('https://auth-web.apized.org.evil.test').matches(), "suffix matches must not pass: ${regex}")
  }
}
