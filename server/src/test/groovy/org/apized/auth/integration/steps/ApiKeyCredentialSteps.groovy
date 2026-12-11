package org.apized.auth.integration.steps

import io.cucumber.java.BeforeAll
import io.cucumber.java.en.Then
import io.cucumber.java.en.When
import io.micronaut.http.HttpRequest
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.exceptions.HttpClientResponseException
import io.restassured.specification.SpecificationQuerier
import org.apized.test.integration.core.IntegrationConfig
import org.apized.test.integration.core.IntegrationContext
import org.apized.test.integration.core.TestRunner

import static org.junit.jupiter.api.Assertions.assertEquals

class ApiKeyCredentialSteps {
  static TestRunner testRunner
  static IntegrationContext context
  private int status

  @BeforeAll
  static void setup() {
    testRunner = IntegrationConfig.testRunner
    context = testRunner.context
  }

  @When('^I access protected users with (valid|wrong secret|malformed) API key ([^\\s]+)$')
  void accessUsers(String kind, String alias) {
    String key = context.eval("\${${alias}.key}").toString()
    if (kind == 'wrong secret') {
      key = key.substring(0, key.indexOf('_', 3) + 1) + 'incorrect-secret'
    } else if (kind == 'malformed') {
      key = 'ak_invalid_secret'
    }

    // Copy only the server address, never the runner's default credentials or cookies.
    def spec = SpecificationQuerier.query(testRunner.getClient(context))
    URI base = URI.create(spec.baseUri)
    URI address = new URI(base.scheme, null, base.host, spec.port, null, null, null)
    HttpClient client = HttpClient.create(address.toURL())
    try {
      def request = HttpRequest.GET('/users').header('Authorization', 'Bearer ' + key)
      try {
        status = client.toBlocking().exchange(request, Map).status().code
      } catch (HttpClientResponseException e) {
        status = e.status.code
      }
    } finally {
      client.close()
    }
  }

  @Then('^the API key request returns status (\\d+)$')
  void assertStatus(int expected) {
    assertEquals(expected, status)
  }
}
