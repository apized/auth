Feature: Session verification

  Background:
    Given there is a user session with
      | name        | Session User         |
      | username    | session@apized.org   |
      | password    | session_password     |
      | permissions | ['auth.session.get'] |
      | verified    | true                 |

  Scenario: A valid bearer token returns the caller's session
    Given There is a token for user session as sessionToken valid for 60 seconds
    When I verify the session for token sessionToken
    Then the request succeeds
    And the response contains
      | username | session@apized.org |

  Scenario: A request without a bearer token is rejected
    When I verify the session without a bearer token
    Then the request fails
