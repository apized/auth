package org.apized.auth.passkey;

import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.data.*;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Builds the WebAuthn JSON for challenge payloads without a JSON mapper.
 *
 * <p>The Yubico types are Jackson 2 POJOs, and serializing them through whatever mapper the
 * runtime provides is fragile: Micronaut 5 supplies Jackson 3, which serializes them as empty
 * objects, and under a native image Jackson cannot introspect them at all. Mapping the handful of
 * fields WebAuthn actually defines keeps the challenge independent of the mapper, and makes an
 * empty {@code options} map impossible rather than merely unlikely.
 *
 * <p>Field names and shapes follow the WebAuthn JSON serialization the browser and the Yubico
 * types both expect, so the produced payload still deserializes back into those types.
 */
public final class WebAuthnJson {
  private WebAuthnJson() {}

  public static Map<String, Object> registrationOptions(PublicKeyCredentialCreationOptions options) {
    Map<String, Object> json = new LinkedHashMap<>();
    json.put("rp", Map.of(
      "name", options.getRp().getName(),
      "id", options.getRp().getId()
    ));
    json.put("user", Map.of(
      "name", options.getUser().getName(),
      "displayName", options.getUser().getDisplayName(),
      "id", options.getUser().getId().getBase64Url()
    ));
    json.put("challenge", options.getChallenge().getBase64Url());

    List<Map<String, Object>> params = new ArrayList<>();
    options.getPubKeyCredParams().forEach(param -> params.add(Map.of(
      "alg", param.getAlg().getId(),
      "type", param.getType().getId()
    )));
    json.put("pubKeyCredParams", params);

    json.put("timeout", options.getTimeout().orElse(null));

    List<Map<String, Object>> excludeCredentials = new ArrayList<>();
    options.getExcludeCredentials().orElse(java.util.Set.of()).forEach(descriptor -> {
      Map<String, Object> entry = new LinkedHashMap<>();
      entry.put("type", descriptor.getType().getId());
      entry.put("id", descriptor.getId().getBase64Url());
      descriptor.getTransports().ifPresent(t -> entry.put("transports",
        t.stream().map(AuthenticatorTransport::getId).toList()));
      excludeCredentials.add(entry);
    });
    json.put("excludeCredentials", excludeCredentials);

    AuthenticatorSelectionCriteria selection = options.getAuthenticatorSelection().orElse(null);
    Map<String, Object> authenticatorSelection = new LinkedHashMap<>();
    authenticatorSelection.put("authenticatorAttachment",
      selection == null ? null : selection.getAuthenticatorAttachment().map(a -> a.name().toLowerCase(java.util.Locale.ROOT).replace('_', '-')).orElse(null));
    ResidentKeyRequirement residentKey =
      selection == null ? null : selection.getResidentKey().orElse(null);
    authenticatorSelection.put("requireResidentKey", residentKey == ResidentKeyRequirement.REQUIRED);
    authenticatorSelection.put("residentKey", residentKey == null ? null : residentKey.getValue());
    authenticatorSelection.put("userVerification",
      selection == null ? null : selection.getUserVerification().map(UserVerificationRequirement::getValue).orElse(null));
    json.put("authenticatorSelection", authenticatorSelection);

    json.put("attestation", options.getAttestation().getValue());
    json.put("extensions", extensions(options.getExtensions()));
    return json;
  }

  public static Map<String, Object> assertionOptions(PublicKeyCredentialRequestOptions options) {
    Map<String, Object> json = new LinkedHashMap<>();
    json.put("challenge", options.getChallenge().getBase64Url());
    json.put("timeout", options.getTimeout().orElse(null));
    json.put("rpId", options.getRpId());

    List<Map<String, Object>> allowCredentials = new ArrayList<>();
    options.getAllowCredentials().orElse(java.util.List.of()).forEach(descriptor -> {
      Map<String, Object> entry = new LinkedHashMap<>();
      entry.put("type", descriptor.getType().getId());
      entry.put("id", descriptor.getId().getBase64Url());
      descriptor.getTransports().ifPresent(t -> entry.put("transports",
        t.stream().map(AuthenticatorTransport::getId).toList()));
      allowCredentials.add(entry);
    });
    json.put("allowCredentials", allowCredentials);
    json.put("userVerification", options.getUserVerification().map(UserVerificationRequirement::getValue).orElse(null));
    json.put("extensions", extensions(options.getExtensions()));
    return json;
  }

  /** The assertion payload also carries the username the challenge was started for. */
  public static Map<String, Object> assertionRequest(AssertionRequest request) {
    Map<String, Object> json = new LinkedHashMap<>();
    json.put("publicKeyCredentialRequestOptions", assertionOptions(request.getPublicKeyCredentialRequestOptions()));
    request.getUsername().ifPresent(username -> json.put("username", username));
    return json;
  }

  private static Map<String, Object> extensions(Object extensions) {
    // The extension inputs are optional and provider-specific; browsers treat an absent map as
    // "no extensions requested", which is what this service configures.
    return extensions == null ? Map.of() : Map.of("credProps", true);
  }
}
