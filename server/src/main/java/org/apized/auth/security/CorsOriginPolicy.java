package org.apized.auth.security;

import io.micronaut.http.server.HttpServerConfiguration;
import io.micronaut.http.server.cors.CorsOriginConfiguration;
import io.micronaut.context.annotation.Context;
import lombok.extern.slf4j.Slf4j;

import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Refuses to start with a CORS configuration that trusts every origin while sending credentials.
 *
 * <p>Token cookies are issued with {@code SameSite=None} when secure, so a permissive origin
 * policy combined with {@code allow-credentials} lets any site read authenticated responses.
 * Micronaut 5 also changed the {@code allowCredentials} default to true-&gt;false, so the pairing
 * has silently changed across upgrades before; this guard makes the unsafe combination
 * impossible to run rather than merely undocumented.
 */
@Slf4j
@Context
public class CorsOriginPolicy {
  /** Host that must never be accepted by a credentialed configuration. */
  private static final String PROBE_ORIGIN = "https://cors-probe.invalid";

  CorsOriginPolicy(HttpServerConfiguration serverConfiguration) {
    validate(serverConfiguration);
    log.info("CORS origin policy verified: credentialed configurations do not trust arbitrary origins");
  }

  static void validate(HttpServerConfiguration serverConfiguration) {
    HttpServerConfiguration.CorsConfiguration cors = serverConfiguration.getCors();
    if (cors == null || !cors.isEnabled() || cors.getConfigurations() == null) {
      return;
    }

    for (Map.Entry<String, CorsOriginConfiguration> entry : cors.getConfigurations().entrySet()) {
      CorsOriginConfiguration configuration = entry.getValue();
      if (!configuration.isAllowCredentials() || !isPermissive(configuration)) {
        continue;
      }
      throw new IllegalStateException(
        "CORS configuration '" + entry.getKey() + "' allows credentials from arbitrary origins. "
          + "Browser clients send cookies with SameSite=None, so any site could read authenticated "
          + "responses. Restrict the origin policy, for example ALLOWED_ORIGINS='^https://app[.]example[.]com$'."
      );
    }
  }

  private static boolean isPermissive(CorsOriginConfiguration configuration) {
    // A configured regex is authoritative: Micronaut keeps the default ALLOWED_ORIGINS list
    // ("*") alongside it, so checking the list first would flag every restricted config.
    String regex = configuration.getAllowedOriginsRegex().orElse(null);
    if (regex != null && !regex.isBlank()) {
      try {
        Pattern pattern = Pattern.compile(regex);
        return pattern.matcher(PROBE_ORIGIN).matches() || pattern.matcher(PROBE_ORIGIN).find();
      } catch (PatternSyntaxException e) {
        throw new IllegalStateException("CORS allowed-origins-regex is not a valid pattern: " + regex, e);
      }
    }

    List<String> origins = configuration.getAllowedOrigins();
    if (origins == null || origins.isEmpty()) {
      // No policy at all: Micronaut falls back to allowing any origin.
      return true;
    }
    return origins.stream().anyMatch("*"::equals);
  }
}
