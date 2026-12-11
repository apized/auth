package org.apized.auth.integration.steps

import io.cucumber.java.BeforeAll
import io.cucumber.java.en.Then
import io.cucumber.java.en.When
import io.restassured.response.Response
import org.apized.test.integration.core.IntegrationConfig
import org.apized.test.integration.core.IntegrationContext
import org.apized.test.integration.core.TestRunner

import static org.junit.jupiter.api.Assertions.*

class OauthLoginSteps {
  static TestRunner testRunner
  static IntegrationContext context
  private Response response

  @BeforeAll
  static void setup() {
    testRunner = IntegrationConfig.testRunner
    context = testRunner.context
  }

  @When('^I complete oauth login for ([^\\s]+) with code ([^\\s]+)$')
  void login(String slug, String code) {
    response = testRunner.getClient(context)
      .redirects().follow(false)
      .queryParam('code', code)
      .get(context.eval("/tokens/oauth/$slug").toString())
  }

  @Then('^the oauth callback returns status (\\d+)$')
  void status(int expected) {
    assertEquals(expected, response.statusCode())
  }

  @Then('^the oauth callback (sets|does not set) a session cookie$')
  void sessionCookie(String expectation) {
    String cookie = response.getHeader('Set-Cookie')
    if (expectation == 'sets') {
      assertNotNull(cookie)
      assertTrue(cookie.toLowerCase().contains('httponly'))
    } else {
      assertNull(cookie)
    }
  }
}
