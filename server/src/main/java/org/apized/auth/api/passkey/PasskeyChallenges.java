package org.apized.auth.api.passkey;

import io.micronaut.serde.annotation.Serdeable;

import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Typed responses for the WebAuthn challenge endpoints.
 *
 * <p>These exist so the generated OpenAPI document describes the challenge rather than declaring
 * an open-ended object. A bare {@code Map} generated {@code additionalProperties: {type: object}},
 * which cannot express the difference between populated and empty options, and that is exactly
 * how a challenge with no {@code challenge}/{@code rp}/{@code user} reached a browser unnoticed.
 */
public final class PasskeyChallenges {
  private PasskeyChallenges() {}

  @Serdeable
  public record RegistrationChallenge(UUID challengeId, RegistrationOptions options) {}

  @Serdeable
  public record RegistrationOptions(
    String challenge,
    RelyingParty rp,
    UserIdentity user,
    List<CredentialParameter> pubKeyCredParams,
    Long timeout,
    List<CredentialDescriptor> excludeCredentials,
    AuthenticatorSelection authenticatorSelection,
    String attestation,
    Map<String, Object> extensions
  ) {}

  @Serdeable
  public record AuthenticationChallenge(UUID challengeId, AuthenticationOptions options) {}

  @Serdeable
  public record AuthenticationOptions(
    String challenge,
    Long timeout,
    String rpId,
    List<CredentialDescriptor> allowCredentials,
    String userVerification,
    Map<String, Object> extensions
  ) {}

  @Serdeable
  public record RelyingParty(String id, String name) {}

  @Serdeable
  public record UserIdentity(String id, String name, String displayName) {}

  @Serdeable
  public record CredentialParameter(Long alg, String type) {}

  @Serdeable
  public record CredentialDescriptor(String type, String id, List<String> transports) {}

  @Serdeable
  public record AuthenticatorSelection(
    String authenticatorAttachment,
    Boolean requireResidentKey,
    String residentKey,
    String userVerification
  ) {}
}
