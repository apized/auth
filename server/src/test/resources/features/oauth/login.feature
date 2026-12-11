Feature: OAuth callback login

  Scenario: A verified user returned by the OAuth client receives a session
    Given there is an oauth named "TestAuth" as oauth
    And there is a user existing with
      | name     | Existing User        |
      | username | existing@example.com |
    And I login as administrator
    And I expect service OauthClient to respond with
      | getUser | {"id":"${existing.id}","username":"existing@example.com","name":"Existing User","verified":true,"roles":[],"permissions":[]} |
    When I complete oauth login for oauth-1 with code accepted
    Then the oauth callback returns status 200
    And the oauth callback sets a session cookie

  Scenario: A provider denial does not issue a session
    Given there is an oauth named "TestAuth" as oauth
    When I complete oauth login for oauth-1 with code denied
    Then the oauth callback returns status 400
    And the oauth callback does not set a session cookie

  Scenario: An unknown OAuth configuration does not issue a session
    When I complete oauth login for missing-provider with code accepted
    Then the oauth callback returns status 400
    And the oauth callback does not set a session cookie
