package org.apized.auth.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.micronaut.context.annotation.Factory;
import jakarta.inject.Singleton;

/**
 * Provides the Jackson mapper used for WebAuthn payloads.
 *
 * <p>Micronaut 5 ships Micronaut Serialization instead of a Jackson mapper bean, and the
 * Yubico WebAuthn types rely on Jackson annotations, so the mapper is provided explicitly.
 */
@Factory
public class JacksonFactory {
  @Singleton
  ObjectMapper jacksonObjectMapper() {
    return new ObjectMapper().findAndRegisterModules();
  }
}
