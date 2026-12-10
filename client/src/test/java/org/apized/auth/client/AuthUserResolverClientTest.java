package org.apized.auth.client;

import io.micronaut.http.client.exceptions.HttpClientResponseException;
import org.apized.core.ApizedConfig;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.assertThrows;
import com.sun.net.httpserver.HttpServer;
import io.micronaut.context.ApplicationContext;
import org.apized.core.security.model.User;
import org.apized.core.context.ApizedContext;
import org.apized.core.context.ContextProvider;
import org.apized.core.context.SerdeContext;
import org.apized.core.context.RequestContext;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import io.micronaut.http.client.annotation.Client;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;

class AuthUserResolverClientTest {
  @Test
  void sendsPermissionMutationsWithServiceBearerAndPropagatesErrors() throws Exception {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    List<String> requests = new ArrayList<>();
    server.createContext("/users/", exchange -> {
      requests.add(exchange.getRequestMethod() + " " + exchange.getRequestURI().getRawPath() + " "
        + exchange.getRequestHeaders().getFirst("Authorization"));
      int status = requests.size() == 3 ? 403 : 202;
      exchange.sendResponseHeaders(status, -1);
      exchange.close();
    });
    server.start();
    try (ApplicationContext context = ApplicationContext.run(Map.of(
      "micronaut.http.services.auth.url", "http://127.0.0.1:" + server.getAddress().getPort()
    ))) {
      AuthUserResolver resolver = new AuthUserResolver();
      resolver.config = new ApizedConfig();
      resolver.config.setToken("service-token");
      resolver.client = context.getBean(AuthUserResolverClient.class);
      UUID id = UUID.fromString("11111111-1111-1111-1111-111111111111");
      String permission = "infinity.organization.get.22222222-2222-2222-2222-222222222222";
      resolver.grantPermission(id, permission);
      resolver.revokePermission(id, permission);
      assertThrows(HttpClientResponseException.class, () -> resolver.grantPermission(id, permission));
      String path = "/users/" + id + "/permissions/" + permission + " Bearer service-token";
      assertEquals(List.of("POST " + path, "DELETE " + path, "POST " + path), requests);
    } finally {
      server.stop(0);
    }
  }
  @Test
  void decodesSessionAndExpandedRolesThroughRealClient() throws Exception {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/tokens/self", exchange -> {
      byte[] body = """
        {"id":"11111111-1111-1111-1111-111111111111","username":"user@example.org","name":"User",
         "permissions":["direct.read"],"roles":[{"id":"22222222-2222-2222-2222-222222222222",
         "name":"reader","permissions":["role.read"]}],"metadata":{}}
        """.getBytes(StandardCharsets.UTF_8);
      exchange.getResponseHeaders().set("Content-Type", "application/json");
      exchange.sendResponseHeaders(200, body.length);
      try (var output = exchange.getResponseBody()) { output.write(body); }
    });
    server.start();
    ContextProvider previousProvider = ApizedContext.provider;
    ApizedContext contextValue = new ApizedContext(new RequestContext(), null, new SerdeContext(), null, null, null);
    ApizedContext.provider = new ContextProvider() {
      @Override public ApizedContext get() { return contextValue; }
      @Override public void destroy() {}
    };
    try (ApplicationContext context = ApplicationContext.run(Map.of(
      "micronaut.http.services.auth.url", "http://127.0.0.1:" + server.getAddress().getPort()
    ))) {
      User user = context.getBean(AuthUserResolverClient.class).verifySession("Bearer example");
      assertEquals("user@example.org", user.getUsername());
      assertEquals(true, user.getPermissions().contains("direct.read"));
      assertEquals(true, user.isAllowed("role.read"));
    } finally {
      ApizedContext.provider = previousProvider;
      server.stop(0);
    }
  }
  @Test
  void usesStableClientIdConfiguredWithFederationAuthBaseUrl() {
    Client client = AuthUserResolverClient.class.getAnnotation(Client.class);

    assertEquals("auth", client.id());
    assertDoesNotThrow(() -> {
      try (ApplicationContext context = ApplicationContext.run(Map.of(
        "apized.federation.auth.base-url", "http://localhost:8080",
        "micronaut.http.services.auth.url", "${apized.federation.auth.base-url}"
      ))) {
        context.getBean(AuthUserResolverClient.class);
      }
    });
  }
}
