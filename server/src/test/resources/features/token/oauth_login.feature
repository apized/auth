Feature: OAuth login binds the callback to the browser that started it

  Background:
    Given I login as administrator
    And I create an oauth with
      | name         | Google   |
      | slug         | google   |
      | provider     | Google   |
      | clientId     | google-id |
      | clientSecret | google-secret |
    And I create an oauth with
      | name         | GitHub   |
      | slug         | github   |
      | provider     | GitHub   |
      | clientId     | github-id |
      | clientSecret | github-secret |
    And there is a user oauthuser with
      | username | oauth@apized.org |
      | password | oauth_password   |
      | name     | OAuth user       |
      | verified | true             |

  Scenario: Starting a login redirects to the provider with a state bound to this browser
    When I start the oauth login for google
    Then the oauth redirect targets accounts.google.com with a state for google
    And the oauth state cookie is host only and bound to the oauth path

  Scenario: Starting an unknown provider is rejected
    When I start the oauth login for unknown-provider
    Then the request fails

  Scenario: A callback carrying the state this browser started with signs the user in
    Given I expect service OauthClient to respond with
      | getUser | { "id": "${oauthuser.id}", "username": "oauth@apized.org", "name": "OAuth user", "verified": true, "roles": [] } |
    When I start the oauth login for google
    And I complete the oauth login for google using the pending state
    Then the request succeeds
    And the oauth state cookie is expired

  Scenario: A callback with no state is rejected and never reaches the provider
    Given I expect service OauthClient to respond with
      | getUser | { "id": "${oauthuser.id}", "username": "oauth@apized.org", "name": "OAuth user", "verified": true, "roles": [] } |
    When I start the oauth login for google
    And I complete the oauth login for google without a state
    Then the request fails
    And the oauth state cookie is expired

  Scenario: A callback without the state cookie is rejected even when the URL carries a state
    Given I expect service OauthClient to respond with
      | getUser | { "id": "${oauthuser.id}", "username": "oauth@apized.org", "name": "OAuth user", "verified": true, "roles": [] } |
    When I start the oauth login for google
    And I complete the oauth login for google without the state cookie
    Then the request fails

  Scenario: A callback whose state does not match the cookie is rejected
    Given I expect service OauthClient to respond with
      | getUser | { "id": "${oauthuser.id}", "username": "oauth@apized.org", "name": "OAuth user", "verified": true, "roles": [] } |
    When I start the oauth login for google
    And I complete the oauth login for google with a state that does not match the cookie
    Then the request fails

  Scenario: A state issued for one provider cannot complete another provider's callback
    Given I expect service OauthClient to respond with
      | getUser | { "id": "${oauthuser.id}", "username": "oauth@apized.org", "name": "OAuth user", "verified": true, "roles": [] } |
    When I start the oauth login for github
    And I complete the oauth login for google using the pending state
    Then the request fails
