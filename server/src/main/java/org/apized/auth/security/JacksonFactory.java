package org.apized.auth.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.micronaut.context.annotation.Factory;
import jakarta.inject.Singleton;

/**
 * Provides the Jackson 2 mapper used for WebAuthn payloads.
 *
 * <p>Micronaut 5 ships Jackson 3 ({@code tools.jackson}) and provides a mapper for it, but the
 * Yubico WebAuthn types are written against Jackson 2 and serialize as empty objects under
 * Jackson 3, which produced registration challenges with no options. Micronaut 5 no longer
 * provides a Jackson 2 mapper, so it is declared here explicitly.
 */
@Factory
public class JacksonFactory {
  @Singleton
  ObjectMapper jacksonObjectMapper() {
    return new ObjectMapper().findAndRegisterModules();
  }
}
