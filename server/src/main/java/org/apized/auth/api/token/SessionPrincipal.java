package org.apized.auth.api.token;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.micronaut.serde.annotation.Serdeable;
import org.apized.core.security.model.User;

import java.util.List;
import java.util.Map;
import java.util.UUID;

@Serdeable
public record SessionPrincipal(
  UUID id, String username, String name, List<SessionRole> roles,
  List<String> permissions, List<String> inferredPermissions, Map<String, Object> metadata
) {
  public static SessionPrincipal from(User user) {
    return new SessionPrincipal(user.getId(), user.getUsername(), user.getName(),
      user.getRoles().stream().map(role -> new SessionRole(role.getId(), role.getName(),
        role.getDescription(), role.getPermissions())).toList(),
      user.getPermissions(), user.getInferredPermissions(), user.getMetadata());
  }

  @Serdeable
  @JsonInclude(JsonInclude.Include.ALWAYS)
  public record SessionRole(UUID id, String name, String description, List<String> permissions) {
    public SessionRole {
      permissions = permissions == null ? List.of() : permissions;
    }
  }
}
