package org.apized.auth.api.passkey;

import io.swagger.v3.oas.annotations.media.Schema;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.persistence.Entity;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Transient;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.apized.auth.api.user.User;
import org.apized.core.model.Apized;
import org.apized.core.model.Action;
import org.apized.core.model.BaseModel;
import org.apized.core.model.Layer;
import org.apized.core.security.annotation.Owner;

import java.util.Map;
import java.util.UUID;

@Getter
@Setter
@Entity
@NoArgsConstructor
@Apized(
  scope = {User.class},
  layers = {Layer.SERVICE, Layer.REPOSITORY},
  extensions = {PasskeyRepositoryExtension.class},
  mcp = false
)
@Schema(name = "AuthPasskey")
public class Passkey extends BaseModel {
  @JsonIgnore
  @ManyToOne
  @Owner(actions = {Action.LIST, Action.GET, Action.CREATE, Action.DELETE})
  private User user;

  private String credentialId;

  @JsonIgnore
  private byte[] publicKeyCose;

  private long signCount;

  private String aaguid;

  private String transports;

  /**
   * Write-only: the ID of the PasskeyChallenge from POST /passkeys/challenges/register.
   */
  @Transient
  @JsonProperty(access = JsonProperty.Access.WRITE_ONLY)
  private UUID challengeId;

  /**
   * Write-only: the PublicKeyCredential JSON object from navigator.credentials.create().
   */
  @Transient
  @JsonProperty(access = JsonProperty.Access.WRITE_ONLY)
  private Map<String, Object> credential;
}
