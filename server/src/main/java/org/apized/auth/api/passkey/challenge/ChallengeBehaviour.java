package org.apized.auth.api.passkey.challenge;

import io.micronaut.serde.ObjectMapper;
import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.*;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import lombok.SneakyThrows;
import org.apized.auth.api.user.User;
import org.apized.auth.api.user.UserRepository;
import org.apized.auth.passkey.PasskeyConfig;
import org.apized.auth.passkey.PasskeyCredentialService;
import org.apized.auth.passkey.WebAuthnJson;
import org.apized.core.behaviour.BehaviourHandler;
import org.apized.core.behaviour.annotation.Behaviour;
import org.apized.core.context.ApizedContext;
import org.apized.core.error.exception.BadRequestException;
import org.apized.core.execution.Execution;
import org.apized.core.model.Action;
import org.apized.core.model.Layer;
import org.apized.core.model.When;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;

@Singleton
@Behaviour(model = Challenge.class, layer = Layer.SERVICE, when = When.BEFORE, actions = Action.CREATE)
public class ChallengeBehaviour implements BehaviourHandler<Challenge> {
  private static final long TTL_SECONDS = 300;

  @Inject
  ObjectMapper objectMapper;

  @Inject
  PasskeyConfig config;

  @Inject
  UserRepository userRepository;

  @Inject
  ChallengeService challengeService;

  @Override
  @SneakyThrows
  public void preCreate(Execution execution, Challenge input) {
    challengeService.deleteByCreatedAtBefore(LocalDateTime.now().minusSeconds(TTL_SECONDS));

    if (ChallengeType.REGISTRATION == input.getType()) {
      User user = userRepository.get(ApizedContext.getSecurity().getUser().getId()).orElseThrow(() -> new BadRequestException("User not found"));

      PublicKeyCredentialCreationOptions options = config.getRelyingParty().startRegistration(
        StartRegistrationOptions.builder()
          .user(UserIdentity.builder()
            .name(user.getUsername())
            .displayName(user.getName())
            .id(PasskeyCredentialService.uuidToByteArray(user.getId()))
            .build())
          .authenticatorSelection(
            AuthenticatorSelectionCriteria.builder()
              .residentKey(ResidentKeyRequirement.PREFERRED)
              .userVerification(UserVerificationRequirement.PREFERRED)
              .build()
          )
          .build()
      );

      Map<String, Object> json = WebAuthnJson.registrationOptions(options);
      input.setUserId(user.getId());
      input.setPayload(objectMapper.writeValueAsString(json));
      input.setOptions(json);
      input._getModelMetadata().getTouched().addAll(List.of("userId", "payload", "options"));

    } else if (ChallengeType.AUTHENTICATION == input.getType()) {
      var builder = StartAssertionOptions.builder()
        .userVerification(UserVerificationRequirement.PREFERRED);
      Optional.ofNullable(input.getUsername()).ifPresent(builder::username);

      AssertionRequest request = config.getRelyingParty().startAssertion(builder.build());

      input.setPayload(objectMapper.writeValueAsString(WebAuthnJson.assertionRequest(request)));
      input.setOptions(WebAuthnJson.assertionOptions(request.getPublicKeyCredentialRequestOptions()));
      input._getModelMetadata().getTouched().addAll(List.of("payload", "options"));

    } else {
      throw new BadRequestException("Invalid challenge type: " + input.getType());
    }
  }
}
