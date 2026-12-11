package org.apized.auth.integration

import com.auth0.jwt.JWT
import org.apized.auth.api.oauth.Oauth
import org.apized.auth.oauth.OauthProvider
import org.junit.jupiter.api.Test

import java.time.Instant
import java.util.Base64

import static org.junit.jupiter.api.Assertions.*

/**
 * Covers the Apple and Microsoft token responses, where name and email are carried in a
 * signed id_token rather than the token endpoint body. The real client tests use
 * Google-shaped JSON, so these branches were previously unexercised.
 */
class OauthProviderMappingTest {

  private static String idToken(Map<String, Object> claims) {
    def encoder = Base64.getUrlEncoder().withoutPadding()
    String header = encoder.encodeToString('{"alg":"none"}'.getBytes('UTF-8'))
    String payload = encoder.encodeToString(new groovy.json.JsonOutput().toJson(claims).getBytes('UTF-8'))
    "${header}.${payload}.".toString()
  }

  @Test
  void appleExtractsEmailFromIdToken() {
    def oauth = new Oauth(provider: OauthProvider.Apple, clientId: 'client', clientSecret: 'secret')
    def response = [id_token: idToken([email: 'apple@example.org', exp: Instant.now().plusSeconds(600).epochSecond]),
                    access_token: 'apple-token']

    assertEquals('apple-token', oauth.getAccessTokenFrom(response))
    assertEquals('apple@example.org', response.email)
  }

  @Test
  void microsoftExtractsNameAndEmailFromIdToken() {
    def oauth = new Oauth(provider: OauthProvider.Microsoft, clientId: 'client', clientSecret: 'secret')
    def response = [id_token: idToken([name: 'Microsoft User', email: 'ms@example.org', exp: Instant.now().plusSeconds(600).epochSecond]),
                    access_token: 'ms-token']

    assertEquals('ms-token', oauth.getAccessTokenFrom(response))
    assertEquals('Microsoft User', response.name)
    assertEquals('ms@example.org', response.email)
  }

  @Test
  void providersWithoutIdTokensReturnTheProviderAccessTokenUnchanged() {
    def oauth = new Oauth(provider: OauthProvider.Google, clientId: 'client', clientSecret: 'secret')
    def response = [access_token: 'google-token']

    assertEquals('google-token', oauth.getAccessTokenFrom(response))
    assertFalse(response.containsKey('email'), 'no id_token means no derived claims')
  }

  @Test
  void missingAccessTokenIsReportedAsNullForTheClientToReject() {
    def oauth = new Oauth(provider: OauthProvider.Google, clientId: 'client', clientSecret: 'secret')

    assertNull(oauth.getAccessTokenFrom([:]))
  }
}
