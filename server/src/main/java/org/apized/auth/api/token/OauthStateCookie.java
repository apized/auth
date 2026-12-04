package org.apized.auth.api.token;

import io.micronaut.context.annotation.Value;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.http.cookie.CookieFactory;
import io.micronaut.http.cookie.SameSite;
import jakarta.inject.Singleton;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Optional;

/**
 * Binds an OAuth authorization request to the browser that started it.
 *
 * <p>Without this, the provider callback is only a {@code code}, so anyone who can obtain a code
 * before it is redeemed can hand the callback URL to another browser and silently sign that browser
 * into the attacker's account (login CSRF). The flow is therefore split in two:
 *
 * <ol>
 *   <li>{@code GET /tokens/oauth/{slug}/authorize} mints a random {@code state}, returns it to the
 *       provider, and stores it in a cookie;</li>
 *   <li>the callback requires the {@code state} it receives to equal the one in that cookie.</li>
 * </ol>
 *
 * <p>The cookie is deliberately <b>host-only</b> — no {@code Domain} attribute. A cookie scoped to a
 * shared parent domain could be written by any sibling subdomain (HttpOnly only stops reads), which
 * would restore the very CSRF this guards against. The session token cookie set on a callback keeps
 * its configured domain; this one must not.
 *
 * <p>The cookie is also cleared on every callback, and a provider authorization code is single use,
 * so a captured callback cannot be replayed.
 */
@Singleton
public class OauthStateCookie {
  /** Cookie carrying the pending state, limited to the OAuth routes. */
  public static final String NAME = "oauth_state";

  /** Path the cookie is scoped to: both the authorize route and the callback live under it. */
  public static final String PATH = "/tokens/oauth";

  /** Default lifetime; a user has this long to complete the provider consent screen. */
  public static final long DEFAULT_TTL_SECONDS = 600;

  /** Longest value we will compare; anything longer was not minted by us. */
  private static final int MAX_VALUE_LENGTH = 256;

  private static final int TOKEN_BYTES = 32;

  private final boolean secure;
  private final long ttlSeconds;
  private final SecureRandom random = new SecureRandom();

  public OauthStateCookie(
    @Value("${auth.cookie.secure}") boolean secure,
    @Value("${auth.oauth.state.ttl-seconds:" + DEFAULT_TTL_SECONDS + "}") long ttlSeconds
  ) {
    this.secure = secure;
    this.ttlSeconds = ttlSeconds > 0 ? ttlSeconds : DEFAULT_TTL_SECONDS;
  }

  /**
   * Mints a state value for {@code slug}. The slug is part of the value so a state issued for one
   * provider cannot be presented to another provider's callback.
   */
  public String mint(String slug) {
    byte[] token = new byte[TOKEN_BYTES];
    random.nextBytes(token);
    return slug + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(token);
  }

  /**
   * Validates a presented state against the value stored in the browser cookie. Every failure mode
   * — missing state, missing cookie, malformed value, slug mismatch — is a rejection.
   */
  public boolean matches(String slug, String presented, String stored) {
    if (slug == null || presented == null || stored == null) {
      return false;
    }
    if (presented.isEmpty() || stored.isEmpty()) {
      return false;
    }
    if (presented.length() > MAX_VALUE_LENGTH || stored.length() > MAX_VALUE_LENGTH) {
      return false;
    }
    String prefix = slug + ".";
    if (!presented.startsWith(prefix) || !stored.startsWith(prefix)) {
      return false;
    }
    return MessageDigest.isEqual(
      presented.getBytes(StandardCharsets.UTF_8),
      stored.getBytes(StandardCharsets.UTF_8)
    );
  }

  /** Reads the pending state from the request cookie, if the browser sent one. */
  public String read(HttpRequest<?> request) {
    if (request == null) {
      return null;
    }
    Optional<Cookie> cookie = request.getCookies().findCookie(NAME);
    return cookie.map(Cookie::getValue).orElse(null);
  }

  /** Stores {@code state} in the pending-state cookie. */
  public void attach(MutableHttpResponse<?> response, String state) {
    response.cookie(cookie(state, ttlSeconds));
  }

  /** Expires the pending-state cookie; called on every callback outcome so state is single use. */
  public void clear(MutableHttpResponse<?> response) {
    response.cookie(cookie("", 0));
  }

  private Cookie cookie(String value, long maxAge) {
    return CookieFactory.INSTANCE.create(NAME, value)
      .path(PATH)
      .maxAge(maxAge)
      .httpOnly(true)
      .sameSite(secure ? SameSite.None : SameSite.Lax)
      .secure(secure);
  }
}
