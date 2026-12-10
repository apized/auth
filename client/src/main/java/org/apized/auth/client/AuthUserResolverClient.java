package org.apized.auth.client;

import io.micronaut.http.HttpResponse;
import io.micronaut.http.annotation.Delete;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Header;
import io.micronaut.http.annotation.PathVariable;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.serde.annotation.SerdeImport;
import org.apized.core.security.model.Role;
import jakarta.validation.constraints.NotNull;
import org.apized.core.security.model.User;

import java.util.Map;
import java.util.UUID;

@SerdeImport(User.class)
@SerdeImport(Role.class)
@Client(id = "auth")
public interface AuthUserResolverClient {
  @Get("/tokens/self")
  User verifySession(@Header(name = "Authorization") String authorization);

  @Get("/tokens/{token}?fields=*,roles.id,roles.name,roles.permissions")
  User getUser(
    @Header(name = "Authorization") String authorization,
    @PathVariable("token") @NotNull String token
  );

  @Get("/users/{userId}?fields=*,roles.id,roles.name,roles.permissions")
  User getUser(
    @Header(name = "Authorization") String authorization,
    @PathVariable("userId") @NotNull UUID userId
  );

  @Post("/users/{userId}/permissions/{permission}")
  HttpResponse<?> grantPermission(@Header(name = "Authorization") String authorization,
    @PathVariable("userId") @NotNull UUID userId, @PathVariable("permission") @NotNull String permission);

  @Delete("/users/{userId}/permissions/{permission}")
  HttpResponse<?> revokePermission(@Header(name = "Authorization") String authorization,
    @PathVariable("userId") @NotNull UUID userId, @PathVariable("permission") @NotNull String permission);

  @Get("/auth/users/{userId}/token")
  Map<String, String> generateToken(
    @Header(name = "Authorization") String authorization,
    @PathVariable("userId") @NotNull UUID userId
  );
}
