Feature: API key lifecycle

  Background:
    Given there is a user keyOwner with
      | name        | Key Owner             |
      | username    | keyOwner@apized.org   |
      | password    | secure_password       |
      | verified    | true                  |
      | permissions | [ 'auth.user.list' ] |
    And I login as keyOwner

  Scenario: An owner creates an API key and receives its secret only once
    When I create an apiKey as apiKey with
      | name | Deployment |
    Then the request succeeds
    And the apiKey response contains
      | name | Deployment |
      | key  | /ak_.*/    |
    When I get an apiKey with id ${apiKey.id}
    Then the request succeeds
    And the response matches apikey/without-secret.json
    When I list the apiKeys
    Then the request succeeds
    And the response matches apikey/page-without-secret.json

  Scenario: Listing API keys excludes another user's keys
    Given there is a user otherOwner with
      | name        | Other Owner            |
      | username    | otherOwner@apized.org  |
      | password    | secure_password        |
      | verified    | true                   |
    And I create an apiKey as ownerKey with
      | name | Owner key |
    And I login as otherOwner
    And I create an apiKey as otherKey with
      | name | Other key |
    And I login as keyOwner
    When I list the apiKeys
    Then the request succeeds
    And the response path "content" contains 1 element
    And the response path "content" contains element with
      | name | Owner key |

  Scenario: Administrator creates a key for another user
    Given I login as administrator
    When I create an API key named "Delegated key" for user ${keyOwner.id} as delegatedKey
    Then the request succeeds
    And the delegatedKey response contains
      | name | Delegated key |
      | key  | /ak_.*/       |
    And I login as keyOwner
    When I list the apiKeys
    Then the request succeeds
    And the response path "content" contains element with
      | name | Delegated key |

  Scenario: Non-administrator cannot create a key for another user
    Given there is a user otherOwner with
      | name     | Other Owner           |
      | username | otherOwner@apized.org |
      | verified | true                  |
    When I create an API key named "Forbidden key" for user ${otherOwner.id} as forbiddenKey
    Then the request fails

  Scenario: Administrator filters API keys by owner
    Given I create an apiKey as ownerKey with
      | name | Owner key |
    And I login as administrator
    And I create an apiKey as adminKey with
      | name | Admin key |
    When I list API keys for user ${keyOwner.id}
    Then the request succeeds
    And the response path "content" contains 1 element
    And the response path "content" contains element with
      | name | Owner key |

  Scenario: Administrator deletes another user's API key
    Given I create an apiKey as ownerKey with
      | name | Owner key |
    And I login as administrator
    When I delete an apiKey with id ${ownerKey.id}
    Then the request succeeds

  Scenario: Another user cannot read or delete an owner's key
    Given I create an apiKey as ownerKey with
      | name | Owner key |
    And there is a user otherOwner with
      | name     | Other Owner           |
      | username | otherOwner@apized.org |
      | verified | true                  |
    And I login as otherOwner
    When I get an apiKey with id ${ownerKey.id}
    Then the request fails
    When I delete an apiKey with id ${ownerKey.id}
    Then the request fails
    And I login as keyOwner
    When I get an apiKey with id ${ownerKey.id}
    Then the request succeeds

  Scenario: Deleting an API key removes its generated record
    When I create an apiKey as apiKey with
      | name | Deployment |
    Then the request succeeds
    When I delete an apiKey with id ${apiKey.id}
    Then the request succeeds
    When I get an apiKey with id ${apiKey.id}
    Then the request fails
