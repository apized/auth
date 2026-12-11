package org.apized.auth.integration

import org.apized.auth.security.PasskeyOriginPolicy
import org.junit.jupiter.api.Test

import static org.junit.jupiter.api.Assertions.*

/**
 * Browsers require rp.id to be the registrable domain of the page origin. Getting this wrong
 * produces a client-side SecurityError that looks like a separate passkey defect, so it is
 * checked at startup instead.
 */
class PasskeyOriginPolicyTest {

  @Test
  void acceptsAnRpIdThatIsTheRegistrableDomainOfTheWebOrigin() {
    assertDoesNotThrow({ PasskeyOriginPolicy.validate('example.com', 'https://auth-web.example.com') } as org.junit.jupiter.api.function.Executable)
  }

  @Test
  void acceptsLocalDevelopment() {
    assertDoesNotThrow({ PasskeyOriginPolicy.validate('localhost', 'http://localhost:3000') } as org.junit.jupiter.api.function.Executable)
  }

  @Test
  void acceptsMultipleOriginsOnTheSameDomain() {
    assertDoesNotThrow({ PasskeyOriginPolicy.validate('example.com', 'https://auth-web.example.com,https://admin.example.com') } as org.junit.jupiter.api.function.Executable)
  }

  @Test
  void rejectsTheApiHostAsRpId() {
    // The failure this guard exists for: the API host is not a suffix of the web origin.
    def failure = assertThrows(IllegalStateException) {
      PasskeyOriginPolicy.validate('auth-server.example.com', 'https://auth-web.example.com')
    }
    assertTrue(failure.message.contains('registrable domain'), failure.message)
  }

  @Test
  void rejectsAnUnrelatedDomain() {
    assertThrows(IllegalStateException) {
      PasskeyOriginPolicy.validate('example.org', 'https://auth-web.example.com')
    }
  }

  @Test
  void rejectsSuffixLookalikes() {
    // 'notexample.com' must not satisfy rp-id 'example.com'.
    assertThrows(IllegalStateException) {
      PasskeyOriginPolicy.validate('example.com', 'https://notexample.com')
    }
  }

  @Test
  void rejectsAnEmptyOriginList() {
    assertThrows(IllegalStateException) {
      PasskeyOriginPolicy.validate('example.com', '  ')
    }
  }
}
