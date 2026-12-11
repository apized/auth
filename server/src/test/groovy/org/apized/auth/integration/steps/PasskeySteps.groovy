package org.apized.auth.integration.steps

import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import io.cucumber.java.BeforeAll
import io.cucumber.java.en.And
import io.restassured.response.Response
import org.apized.auth.integration.simulator.PasskeySimulator
import org.apized.test.integration.core.IntegrationConfig
import org.apized.test.integration.core.IntegrationContext
import org.apized.test.integration.core.TestRunner
import org.apized.test.integration.steps.AbstractSteps

class PasskeySteps extends AbstractSteps {

  static TestRunner testRunner
  static IntegrationContext context

  // Per-scenario simulator — same key pair used for registration and authentication
  final PasskeySimulator simulator = new PasskeySimulator()

  // Per-scenario storage of parsed challenge responses, keyed by alias
  final Map<String, Map> storedChallenges = [:]

  @BeforeAll
  static void setup() {
    testRunner = IntegrationConfig.getTestRunner()
    context = testRunner.context
  }

  @And('^I start a passkey registration challenge as ([^\\s]+)$')
  void startPasskeyRegistrationChallenge(String alias) {
    Response response = testRunner.getClient(context)
      .post(context.eval("/passkeys/challenges/register").toString())
    boolean success = (response.statusCode() / 100 as int) == 2
    context.addResponse('challenge', success, response.asString(), alias)
    if (success) {
      storedChallenges[alias] = new JsonSlurper().parseText(response.asString()) as Map
      assertRunnableOptions(storedChallenges[alias], 'registration')
    }
  }

  /**
   * The challenge must carry everything navigator.credentials.create() needs. Asserted here so an
   * empty options map (which browsers silently cannot use) fails the suite rather than shipping.
   */
  private static void assertRunnableOptions(Map challengeData, String kind) {
    def options = challengeData.options
    assert options instanceof Map && !options.isEmpty(), "challenge returned empty ${kind} options"
    if (kind == 'registration') {
      ['challenge', 'rp', 'user', 'pubKeyCredParams'].each { key ->
        assert options[key], "challenge options are missing '${key}'"
      }
      def algorithms = (options.pubKeyCredParams as List).collect { it.alg }
      assert algorithms.containsAll([-7, -257]),
        "challenge options must offer ES256 (-7) and RS256 (-257), got ${algorithms}"
      assert (options.rp as Map).id, "challenge options are missing rp.id"
      assert (options.user as Map).id, "challenge options are missing user.id"
    } else {
      ['challenge', 'rpId'].each { key ->
        assert options[key], "challenge options are missing '${key}'"
      }
    }
  }

  @And('^I complete passkey registration using challenge ([^\\s]+) as ([^\\s]+)$')
  void completePasskeyRegistration(String challengeAlias, String passkeyAlias) {
    def challengeData = storedChallenges[challengeAlias]
    def credential = simulator.registrationResponse(
      challengeData.options.challenge as String,
      "localhost",
      "http://localhost:3000"
    )
    Response response = testRunner.getClient(context)
      .body(JsonOutput.toJson([challengeId: challengeData.challengeId, credential: credential]))
      .post(context.eval("/passkeys/register").toString())
    context.addResponse('passkey', (response.statusCode() / 100 as int) == 2, response.asString(), passkeyAlias)
  }

  @And('^I start a passkey authentication challenge as ([^\\s]+)$')
  void startPasskeyAuthenticationChallenge(String alias) {
    requestPasskeyAuthenticationChallenge(alias, null)
  }

  @And('^I start a passkey authentication challenge for username ([^\\s]+) as ([^\\s]+)$')
  void startPasskeyAuthenticationChallengeForUsername(String username, String alias) {
    requestPasskeyAuthenticationChallenge(alias, [username: username])
  }

  private void requestPasskeyAuthenticationChallenge(String alias, Map<String, String> body) {
    def request = testRunner.getClient(context)
    if (body != null) request.body(JsonOutput.toJson(body))
    Response response = request.post(context.eval("/passkeys/challenges/authentication").toString())
    boolean success = (response.statusCode() / 100 as int) == 2
    context.addResponse('challenge', success, response.asString(), alias)
    if (success) {
      storedChallenges[alias] = new JsonSlurper().parseText(response.asString()) as Map
      assertRunnableOptions(storedChallenges[alias], 'authentication')
    }
  }

  @And('^I authenticate with the passkey using challenge ([^\\s]+) as user ([^\\s]+)$')
  void authenticateWithPasskey(String challengeAlias, String userAlias) {
    def challengeData = storedChallenges[challengeAlias]
    def userId = UUID.fromString(context.eval("\${${userAlias}.id}").toString())
    def userHandle = PasskeySimulator.uuidToBytes(userId)
    def credential = simulator.authenticationResponse(
      challengeData.options.challenge as String,
      "localhost",
      "http://localhost:3000",
      userHandle
    )
    Response response = testRunner.getClient(context)
      .body(JsonOutput.toJson([challengeId: challengeData.challengeId, credential: credential]))
      .post(context.eval("/passkeys/authentication").toString())
    context.addResponse('token', (response.statusCode() / 100 as int) == 2, response.asString(), null)
  }

  @And('^I authenticate with challenge ([^\\s]+) as user ([^\\s]+) with (wrong origin|wrong RP ID|altered signature)$')
  void authenticateWithInvalidAssertion(String challengeAlias, String userAlias, String defect) {
    def challengeData = storedChallenges[challengeAlias]
    def userId = UUID.fromString(context.eval("\${${userAlias}.id}").toString())
    def credential = simulator.authenticationResponse(
      challengeData.options.challenge as String,
      defect == 'wrong RP ID' ? 'attacker.example' : 'localhost',
      defect == 'wrong origin' ? 'https://attacker.example' : 'http://localhost:3000',
      PasskeySimulator.uuidToBytes(userId)
    )
    if (defect == 'altered signature') {
      byte[] signature = Base64.urlDecoder.decode(credential.response.signature as String)
      signature[signature.length - 1] = (byte) (signature[signature.length - 1] ^ 1)
      credential.response.signature = PasskeySimulator.base64UrlEncode(signature)
    }
    Response response = testRunner.getClient(context)
      .body(JsonOutput.toJson([challengeId: challengeData.challengeId, credential: credential]))
      .post(context.eval('/passkeys/authentication').toString())
    context.addResponse('token', (response.statusCode() / 100 as int) == 2, response.asString(), null)
  }

  @And('^I list my passkeys$')
  void listMyPasskeys() {
    Response response = testRunner.getClient(context)
      .get(context.eval("/passkeys").toString())
    context.addResponse('passkey', (response.statusCode() / 100 as int) == 2, response.asString(), null)
  }

  @And('^the passkey page has (\\d+) elements$')
  void passkeyResponseContainsElements(int count) {
    def response = context.lastestResponse as List
    assert response.size() == count
  }

  @And('^I complete passkey registration with a non-existent challenge$')
  void completePasskeyRegistrationWithInvalidChallenge() {
    def credential = simulator.registrationResponse("fakechallenge", "localhost", "http://localhost:3000")
    Response response = testRunner.getClient(context)
      .body(JsonOutput.toJson([challengeId: UUID.randomUUID().toString(), credential: credential]))
      .post(context.eval("/passkeys/register").toString())
    context.addResponse('passkey', (response.statusCode() / 100 as int) == 2, response.asString(), null)
  }

  @And('^I authenticate with the passkey using a non-existent challenge$')
  void authenticateWithInvalidChallenge() {
    def credential = simulator.authenticationResponse("fakechallenge", "localhost", "http://localhost:3000", new byte[16])
    Response response = testRunner.getClient(context)
      .body(JsonOutput.toJson([challengeId: UUID.randomUUID().toString(), credential: credential]))
      .post(context.eval("/passkeys/authentication").toString())
    context.addResponse('token', (response.statusCode() / 100 as int) == 2, response.asString(), null)
  }

  @And('^I delete passkey ([^\\s]+)$')
  void deletePasskey(String alias) {
    def passkeyId = context.eval("\${${alias}.id}").toString()
    Response response = testRunner.getClient(context)
      .delete(context.eval("/passkeys/${passkeyId}").toString())
    context.addResponse('passkey', (response.statusCode() / 100 as int) == 2, response.asString(), null)
  }
}
