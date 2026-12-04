package org.apized.auth.api.token;

import io.micronaut.http.HttpResponse;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.http.cookie.SameSite;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OauthStateCookieTest {
  private static final String SLUG = "google";

  private final OauthStateCookie state = new OauthStateCookie(true, 600);

  @Test
  void mintsAnUnguessableStateBoundToTheProvider() {
    String first = state.mint(SLUG);
    String second = state.mint(SLUG);

    assertTrue(first.startsWith(SLUG + "."));
    assertTrue(first.length() > SLUG.length() + 32);
    assertNotEquals(first, second);
  }

  @Test
  void acceptsTheStateItStoredInTheBrowser() {
    String minted = state.mint(SLUG);

    assertTrue(state.matches(SLUG, minted, minted));
  }

  @Test
  void rejectsACallbackWithNoState() {
    String minted = state.mint(SLUG);

    assertFalse(state.matches(SLUG, null, minted), "a callback without a state parameter must be rejected");
    assertFalse(state.matches(SLUG, "", minted), "an empty state must be rejected");
  }

  @Test
  void rejectsACallbackWhenTheBrowserHasNoStateCookie() {
    String minted = state.mint(SLUG);

    assertFalse(state.matches(SLUG, minted, null), "a state with no originating cookie must be rejected");
    assertFalse(state.matches(SLUG, minted, ""), "an empty cookie value must be rejected");
  }

  @Test
  void rejectsAStateThatIsNotTheOneStoredInTheBrowser() {
    assertFalse(state.matches(SLUG, state.mint(SLUG), state.mint(SLUG)));
  }

  @Test
  void rejectsAStateIssuedForAnotherProvider() {
    String githubState = state.mint("github");

    assertFalse(
      state.matches(SLUG, githubState, githubState),
      "a state issued for one provider must not complete another provider's callback"
    );
  }

  @Test
  void rejectsAStateTheBrowserCookieWasNotIssuedFor() {
    String presented = state.mint(SLUG);

    assertFalse(state.matches(SLUG, presented, state.mint("github")));
  }

  @Test
  void rejectsOversizedValuesWithoutComparingThem() {
    String minted = state.mint(SLUG);
    String oversized = SLUG + "." + "a".repeat(512);

    assertFalse(state.matches(SLUG, oversized, minted));
    assertFalse(state.matches(SLUG, minted, oversized));
  }

  @Test
  void storesTheStateInAHostOnlyHttpOnlyCookie() {
    String minted = state.mint(SLUG);
    MutableHttpResponse<?> response = HttpResponse.ok();

    state.attach(response, minted);

    Cookie cookie = response.getCookies().findCookie(OauthStateCookie.NAME).orElseThrow();
    assertEquals(minted, cookie.getValue());
    assertEquals("/tokens/oauth", cookie.getPath());
    assertTrue(cookie.isHttpOnly());
    assertTrue(cookie.isSecure());
    assertEquals(SameSite.None, cookie.getSameSite().orElse(null));
    assertEquals(600, cookie.getMaxAge());
    assertNull(
      cookie.getDomain(),
      "the cookie must stay host only; a parent-domain cookie can be written by any sibling subdomain"
    );
  }

  @Test
  void clearsTheStateCookieSoItCannotBeReused() {
    MutableHttpResponse<?> response = HttpResponse.ok();

    state.clear(response);

    Cookie cookie = response.getCookies().findCookie(OauthStateCookie.NAME).orElseThrow();
    assertEquals("", cookie.getValue());
    assertEquals(0, cookie.getMaxAge());
    assertNull(cookie.getDomain());
  }

  @Test
  void fallsBackToSameSiteLaxOverPlainHttp() {
    OauthStateCookie insecure = new OauthStateCookie(false, 600);
    MutableHttpResponse<?> response = HttpResponse.ok();

    insecure.attach(response, insecure.mint(SLUG));

    Cookie cookie = response.getCookies().findCookie(OauthStateCookie.NAME).orElseThrow();
    assertEquals(SameSite.Lax, cookie.getSameSite().orElse(null));
    assertFalse(cookie.isSecure());
  }

  @Test
  void ignoresAnUnsetOrNegativeTtl() {
    OauthStateCookie noTtl = new OauthStateCookie(true, 0);
    MutableHttpResponse<?> response = HttpResponse.ok();

    noTtl.attach(response, noTtl.mint(SLUG));

    Cookie cookie = response.getCookies().findCookie(OauthStateCookie.NAME).orElseThrow();
    assertEquals(OauthStateCookie.DEFAULT_TTL_SECONDS, cookie.getMaxAge());
  }
}
