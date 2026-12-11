Feature: API key credentials

  Background:
    Given there is a user credentialOwner with
      | name        | Credential Owner          |
      | username    | credentialOwner@apized.org |
      | verified    | true                      |
      | permissions | [ 'auth.user.list' ]      |
    And I login as credentialOwner
    And I create an apiKey as credentialKey with
      | name | Credential key |
    And the request succeeds

  Scenario: A valid API key authenticates its owner
    When I access protected users with valid API key credentialKey
    Then the API key request returns status 200

  Scenario: An incorrect secret cannot authenticate
    When I access protected users with wrong secret API key credentialKey
    Then the API key request returns status 403

  Scenario: A malformed API key cannot authenticate
    When I access protected users with malformed API key credentialKey
    Then the API key request returns status 403

  Scenario: A deleted API key cannot authenticate
    Given I delete an apiKey with id ${credentialKey.id}
    And the request succeeds
    When I access protected users with valid API key credentialKey
    Then the API key request returns status 403
