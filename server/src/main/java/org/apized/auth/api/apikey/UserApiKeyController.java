package org.apized.auth.api.apikey;

import io.micronaut.http.annotation.Body;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Post;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.scheduling.annotation.ExecuteOn;
import io.micronaut.serde.annotation.Serdeable;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.apized.core.context.ApizedContext;
import org.apized.core.error.exception.ForbiddenException;

import java.util.UUID;

@Controller("/users/{userId}/apiKeys")
@ExecuteOn(TaskExecutors.BLOCKING)
@Transactional
public class UserApiKeyController {
  @Inject ApiKeyService apiKeyService;

  @Serdeable
  public record CreateRequest(@NotBlank String name) {}

  @Post
  @Operation(operationId = "CreateUserApiKey", tags = {"ApiKey"},
    summary = "Create an API key for a user (administrator only)",
    security = @SecurityRequirement(name = "bearerAuth"))
  public ApiKey create(UUID userId, @Valid @Body CreateRequest request) {
    var principal = ApizedContext.getSecurity().getUser();
    if (!principal.isAllowed("*") || principal.getMetadata().containsKey("apiKeyId")) {
      throw new ForbiddenException("Only administrators can create API keys for other users", "*");
    }
    ApiKey key = new ApiKey();
    key.setName(request.name());
    key.setTargetUserId(userId);
    key._getModelMetadata().getTouched().add("name");
    return apiKeyService.create(key);
  }
}
