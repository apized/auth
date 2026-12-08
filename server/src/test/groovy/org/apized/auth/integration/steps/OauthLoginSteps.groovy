package org.apized.auth.integration.steps

import groovy.json.JsonOutput
import io.cucumber.java.BeforeAll
import io.cucumber.java.en.Then
import io.cucumber.java.en.When
import io.restassured.response.Response
import org.apized.test.integration.core.IntegrationConfig
import org.apized.test.integration.core.IntegrationContext
import org.apized.test.integration.core.TestRunner
import org.apized.test.integration.steps.AbstractSteps

import java.net.URI
import java.net.URLDecoder

/**
 * Drives the OAuth login contract the way a browser does: start the flow, then come back to the
 * callback carrying the state cookie the start response set.
 */
class OauthLoginSteps extends AbstractSteps {
  static TestRunner testRunner
  static IntegrationContext context

  static Response startResponse
  static String startState
  static String startCookie

  @BeforeAll
  static void setup() {
    testRunner = IntegrationConfig.getTestRunner()
    context = testRunner.context
  }

  @When('^I start the oauth login for ([^\\s]+)$')
  void startOauthLogin(String slug) {
    startResponse = testRunner.getClient(context)
      .redirects().follow(false)
      .get(context.eval("/tokens/oauth/${slug}/authorize") as String)

    startCookie = startResponse.getCookie('oauth_state')
    String location = startResponse.getHeader('Location')
    startState = location ? queryParameter(location, 'state') : null

    // A redirect has no JSON body, so only the status is recorded for the shared assertions.
    context.addResponse('oauthStart', (startResponse.statusCode() / 100 as int) == 3, null, null)
  }

  @Then('^the oauth redirect targets ([^\\s]+) with a state for ([^\\s]+)$')
  void assertRedirect(String host, String slug) {
    assert startResponse.statusCode() == 302 : "expected a redirect, got ${startResponse.statusCode()}"
    String location = startResponse.getHeader('Location')
    assert location != null : 'redirect has no Location header'
    assert URI.create(location).host == host

    assert startState != null && startState.startsWith("${slug}.") : "state is not bound to ${slug}"
    assert startCookie != null && startCookie == startState : 'the state cookie does not carry the redirected state'
    assert queryParameter(location, 'redirect_uri')?.endsWith("/tokens/oauth/${slug}")
  }

  @Then('^the oauth state cookie is host only and bound to the oauth path$')
  void assertStateCookieFlags() {
    String header = stateCookieHeaders().find { it.contains('oauth_state=') }
    assert header != null : 'no state cookie was set'
    assert header.contains('Path=/tokens/oauth')
    assert header.toLowerCase().contains('httponly') : "state cookie is readable by script: ${header}"
    assert !header.contains('Domain=') : 'a parent-domain state cookie can be written by any sibling subdomain'
  }

  @When('^I complete the oauth login for ([^\\s]+) using the pending state$')
  void completeWithPendingState(String slug) {
    completeOauth(slug, startState, startCookie)
  }

  @When('^I complete the oauth login for ([^\\s]+) without a state$')
  void completeWithoutState(String slug) {
    completeOauth(slug, null, startCookie)
  }

  @When('^I complete the oauth login for ([^\\s]+) without the state cookie$')
  void completeWithoutCookie(String slug) {
    completeOauth(slug, startState, null)
  }

  @When('^I complete the oauth login for ([^\\s]+) with a state that does not match the cookie$')
  void completeWithMismatchedState(String slug) {
    completeOauth(slug, "${slug}.not-the-state-in-the-cookie", startCookie)
  }

  @Then('^the oauth state cookie is expired$')
  void assertStateCookieIsExpired() {
    String header = stateCookieHeaders().find { it.contains('oauth_state=') }
    assert header != null : 'the callback response did not expire the state cookie'
    assert header.toLowerCase().contains('max-age=0') : "state cookie was not expired: ${header}"
  }

  private void completeOauth(String slug, String state, String cookie) {
    Map<String, String> payload = [ code: 'provider-authorization-code' ]
    if (state != null) {
      payload.state = state
    }

    def client = testRunner.getClient(context)
      .contentType('application/json')
      .body(JsonOutput.toJson(payload))

    if (cookie != null) {
      client.header('Cookie', "oauth_state=${cookie}".toString())
    }

    Response response = client.post(context.eval("/tokens/oauth/${slug}") as String)
    startResponse = response
    // The callback answers with HTML, so only the status is recorded for the shared assertions.
    context.addResponse('oauth', (response.statusCode() / 100 as int) == 2, null, null)
  }

  private List<String> stateCookieHeaders() {
    List<String> values = startResponse.getHeaders().getValues('Set-Cookie')
    return values == null ? [] : values
  }

  private static String queryParameter(String url, String name) {
    String query = URI.create(url).query
    if (query == null) {
      return null
    }
    String pair = query.split('&').find { it.startsWith("${name}=") }
    return pair == null ? null : URLDecoder.decode(pair.substring(name.length() + 1), 'UTF-8')
  }
}
