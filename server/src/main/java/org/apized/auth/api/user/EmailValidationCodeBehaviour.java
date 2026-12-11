package org.apized.auth.api.user;

import io.micronaut.context.annotation.Value;
import jakarta.inject.Singleton;
import org.apized.auth.security.CodeGenerator;
import org.apized.core.behaviour.BehaviourHandler;
import org.apized.core.behaviour.annotation.Behaviour;
import org.apized.core.execution.Execution;
import org.apized.core.model.Action;
import org.apized.core.model.Layer;
import org.apized.core.model.When;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

@Behaviour(
  model = User.class,
  when = When.BEFORE,
  layer = Layer.SERVICE,
  actions = {Action.CREATE, Action.UPDATE}
)
@Singleton
public class EmailValidationCodeBehaviour implements BehaviourHandler<User> {
  @Value("${auth.recovery.email-verification-duration:PT24H}")
  Duration verificationDuration;
  @Override
  public void preCreate(Execution execution, User input) {
    generateEmailValidationCode(input);
  }

  @Override
  public void preUpdate(Execution execution, UUID id, User input) {
    generateEmailValidationCode(input);
  }

  private void generateEmailValidationCode(User input) {
    if (!input.isVerified()) {
      input.setEmailVerificationCode(CodeGenerator.generateCode());
      input.setEmailVerificationExpiresAt(Instant.now().plus(verificationDuration));
      input._getModelMetadata().getTouched().add("emailVerificationCode");
      input._getModelMetadata().getTouched().add("emailVerificationExpiresAt");
    } else if (input.getEmailVerificationCode() != null || input.getEmailVerificationExpiresAt() != null) {
      input.setEmailVerificationCode(null);
      input.setEmailVerificationExpiresAt(null);
      input._getModelMetadata().getTouched().add("emailVerificationCode");
      input._getModelMetadata().getTouched().add("emailVerificationExpiresAt");
    }
  }
}
