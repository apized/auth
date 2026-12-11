Feature: User permission granting

  Background:
    Given there is a user user with
      | name        | Test user       |
      | username    | user@apized.org |
      | password    | user_password   |
      | permissions | ['auth.user']   |
    And there is a user other with
      | name     | Other user       |
      | username | other@apized.org |
      | password | other_password   |

  Scenario: Can grant permission to other users
    Given I login as user
    When I grant the auth.user permission to the user with id ${other.id}
    Then the request succeeds
    And I get a user with id ${other.id}
    And the response path "permissions" contains element with
      | _ | auth.user |

  Scenario: Can grant sub-permission to other users
    Given I login as user
    When I grant the auth.user.get permission to the user with id ${other.id}
    Then the request succeeds
    And I get a user with id ${other.id}
    And the response path "permissions" contains element with
      | _ | auth.user.get |

  Scenario: Denied grant leaves the target's direct permissions unchanged
    Given I login as user
    When I grant the auth.role permission to the user with id ${other.id}
    Then the request fails
    And I login as administrator
    When I get a user with id ${other.id}
    Then the request succeeds
    And the response path "permissions" contains 0 elements with
      | _ | auth.role |

  Scenario: User can't grant permission he doesn't have to other users
    Given I login as user
    When I grant the auth.role permission to the user with id ${other.id}
    Then the request fails
    And the response path "errors" contains element with
      | message | (auth.role) Not allowed to grant permission auth.role |

  Scenario: User can't grant parent permission to other users
    Given I login as user
    When I grant the auth permission to the user with id ${other.id}
    Then the request fails
    And the response path "errors" contains element with
      | message | (auth) Not allowed to grant permission auth |

  Scenario: A permission implied by a role is not duplicated as a direct grant
    Given there is a role reader with
      | name        | Reader            |
      | permissions | ['auth.user.get'] |
    And I login as administrator
    When I update an user with id ${other.id} with
      | roles | [ '${reader.id}' ] |
    Then the request succeeds
    When I grant the auth.user.get permission to the user with id ${other.id}
    Then the request succeeds
    And I get a user with id ${other.id}
    And the response path "permissions" contains 0 elements with
      | _ | auth.user.get |

  Scenario: Repeated grants do not duplicate a direct permission
    Given I login as user
    When I grant the auth.user.get permission to the user with id ${other.id}
    Then the request succeeds
    When I grant the auth.user.get permission to the user with id ${other.id}
    Then the request succeeds
    And I get a user with id ${other.id}
    And the response path "permissions" contains 1 elements with
      | _ | auth.user.get |