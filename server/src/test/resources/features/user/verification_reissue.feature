Feature: Verification code reissue on login

  Background:
    Given there is a user pending with
      | name     | Pending User       |
      | username | pending@apized.org |
      | password | pending_password   |
      | verified | false              |

  Scenario: A correct password replaces an expired verification code
    Given I expire the verification code for pending as expired
    And the verification code for pending is stored as staleCode
    When I login with username pending@apized.org and password pending_password
    Then the request fails
    And the response path "errors" contains element with
      | message | Email verification pending |
    And the verification code for pending is different from staleCode
    And the verification code for pending is stored as reissued
    And I login as anonymous
    When I verify user pending@apized.org with code ${reissued}
    Then the request succeeds

  Scenario: A correct password replaces a code that predates expiry support
    Given I expire the verification code for pending as legacy
    And the verification code for pending is stored as staleCode
    When I login with username pending@apized.org and password pending_password
    Then the request fails
    And the response path "errors" contains element with
      | message | Email verification pending |
    And the verification code for pending is different from staleCode
    And the verification code for pending is stored as reissued
    And I login as anonymous
    When I verify user pending@apized.org with code ${reissued}
    Then the request succeeds

  Scenario: An unexpired code is never replaced by a login attempt
    Given the verification code for pending is stored as staleCode
    When I login with username pending@apized.org and password pending_password
    Then the request fails
    And the verification code for pending is unchanged from staleCode

  Scenario: A wrong password never reissues a verification code
    Given I expire the verification code for pending as expired
    And the verification code for pending is stored as staleCode
    When I login with username pending@apized.org and password wrong_password
    Then the request fails
    And the response path "errors" contains element with
      | message | Not authorized |
    And the verification code for pending is unchanged from staleCode
