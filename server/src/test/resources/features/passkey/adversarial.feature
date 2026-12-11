Feature: Passkey authentication security boundaries

  Background:
    Given there is a user passkeyOwner with
      | name     | Passkey Owner           |
      | username | passkeyOwner@apized.org |
      | password | secure_password         |
      | verified | true                    |
    And I login as passkeyOwner
    And I start a passkey registration challenge as regChallenge
    And I complete passkey registration using challenge regChallenge as ownerPasskey
    Then the request succeeds
    And I login as anonymous

  Scenario Outline: Reject an invalid WebAuthn assertion
    Given I start a passkey authentication challenge as authChallenge
    When I authenticate with challenge authChallenge as user passkeyOwner with <defect>
    Then the request fails

    Examples:
      | defect            |
      | wrong origin      |
      | wrong RP ID       |
      | altered signature |

  Scenario: Reject another user's credential with the claimed user's handle
    Given there is a user anotherUser with
      | name     | Another User            |
      | username | anotherUser@apized.org      |
      | password | secure_password         |
      | verified | true                    |
    And I login as anonymous
    And I start a passkey authentication challenge as authChallenge
    When I authenticate with the passkey using challenge authChallenge as user anotherUser
    Then the request fails

  Scenario: Reject another user's credential for a username-bound challenge
    Given there is a user anotherUser with
      | name     | Another User            |
      | username | anotherUser@apized.org      |
      | password | secure_password         |
      | verified | true                    |
    And I login as anonymous
    And I start a passkey authentication challenge for username anotherUser@apized.org as authChallenge
    When I authenticate with the passkey using challenge authChallenge as user passkeyOwner
    Then the request fails
