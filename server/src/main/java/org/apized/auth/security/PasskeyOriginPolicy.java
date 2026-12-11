package org.apized.auth.security;

import io.micronaut.context.annotation.Context;
import io.micronaut.context.annotation.Value;
import lombok.extern.slf4j.Slf4j;

import java.net.URI;
import java.util.Arrays;
import java.util.List;

/**
 * Refuses to start when the WebAuthn relying-party id cannot match the configured web origins.
 *
 * <p>Browsers require {@code rp.id} to be the registrable domain of the page origin that calls
 * {@code navigator.credentials.create()}. A challenge built with the API host instead (for example
 * {@code auth-server.example.com} rather than {@code example.com}) is rejected client-side with a
 * SecurityError, which looks like a second, unrelated passkey defect. The same origin list also
 * gates verification, so a mismatch there fails after the user has already interacted.
 */
@Slf4j
@Context
public class PasskeyOriginPolicy {
  PasskeyOriginPolicy(
    @Value("${auth.passkey.rp-id}") String rpId,
    @Value("${auth.passkey.origins}") String origins
  ) {
    validate(rpId, origins);
    log.info("WebAuthn relying party '{}' accepts origins {}", rpId, origins);
  }

  static void validate(String rpId, String origins) {
    List<String> configured = Arrays.stream(origins.split(","))
      .map(String::trim)
      .filter(origin -> !origin.isEmpty())
      .toList();

    if (configured.isEmpty()) {
      throw new IllegalStateException(
        "auth.passkey.origins is empty; browsers cannot complete a passkey ceremony without a "
          + "configured web origin (set AUTH_PASSKEY_ORIGINS)."
      );
    }

    for (String origin : configured) {
      String host;
      try {
        host = URI.create(origin).getHost();
      } catch (IllegalArgumentException e) {
        throw new IllegalStateException("auth.passkey.origins contains an invalid origin: " + origin, e);
      }
      if (host == null) {
        throw new IllegalStateException("auth.passkey.origins contains an origin without a host: " + origin);
      }
      // rp.id must be the registrable domain: the page origin equals it or is a subdomain of it.
      if (!host.equals(rpId) && !host.endsWith("." + rpId)) {
        throw new IllegalStateException(
          "WebAuthn rp-id '" + rpId + "' cannot be used from origin '" + origin
            + "'. Browsers require rp.id to be the registrable domain of the page origin, so set "
            + "AUTH_PASSKEY_RP_ID to that domain (for example 'example.com', not the API host)."
        );
      }
    }
  }
}
