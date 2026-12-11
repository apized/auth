package org.apized.auth.client;

import com.sun.net.httpserver.HttpServer;
import io.micronaut.context.ApplicationContext;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import org.apized.core.context.ApizedContext;
import org.apized.core.context.ContextProvider;
import org.apized.core.context.RequestContext;
import org.apized.core.context.SerdeContext;
import org.apized.core.security.model.User;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** Verifies API-key credentials survive the client hop to the session endpoint. */
class ClientApiKeySessionTest {

  @Test
  void forwardsApiKeyAsBearerAndDecodesTheApiKeySession() throws Exception {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    List<String> authorizations = new ArrayList<>();
    server.createContext("/tokens/self", exchange -> {
      String authorization = exchange.getRequestHeaders().getFirst("Authorization");
      authorizations.add(authorization);
      if (authorization == null || !authorization.startsWith("Bearer ak_")) {
        exchange.sendResponseHeaders(401, -1);
        exchange.close();
        return;
      }
      byte[] body = """
        {"id":"11111111-1111-1111-1111-111111111111","username":"key@example.org","name":"Key Owner",
         "permissions":["direct.read"],"roles":[],"metadata":{"apiKeyId":"33333333-3333-3333-3333-333333333333"}}
        """.getBytes(StandardCharsets.UTF_8);
      exchange.getResponseHeaders().set("Content-Type", "application/json");
      exchange.sendResponseHeaders(200, body.length);
      try (var output = exchange.getResponseBody()) {
        output.write(body);
      }
    });
    server.start();

    ContextProvider previousProvider = ApizedContext.provider;
    ApizedContext contextValue = new ApizedContext(new RequestContext(), null, new SerdeContext(), null, null, null);
    ApizedContext.provider = new ContextProvider() {
      @Override public ApizedContext get() { return contextValue; }
      @Override public void destroy() {}
    };
    String apiKey = "ak_33333333-3333-3333-3333-333333333333_secret";
    try (ApplicationContext context = ApplicationContext.run(Map.of(
      "micronaut.http.services.auth.url", "http://127.0.0.1:" + server.getAddress().getPort()
    ))) {
      AuthUserResolverClient client = context.getBean(AuthUserResolverClient.class);

      User user = client.verifySession("Bearer " + apiKey);
      assertEquals("key@example.org", user.getUsername());
      assertTrue(user.getPermissions().contains("direct.read"));
      assertEquals("33333333-3333-3333-3333-333333333333", user.getMetadata().get("apiKeyId"));
      assertFalse(user.isAllowed("role.read"), "API keys must not inherit role permissions");

      // A rejected credential must surface as an error, never as an anonymous success.
      assertThrows(HttpClientResponseException.class, () -> client.verifySession("Bearer not-a-key"));

      assertEquals(2, authorizations.size());
      assertEquals("Bearer " + apiKey, authorizations.get(0));
    } finally {
      ApizedContext.provider = previousProvider;
      server.stop(0);
    }
  }
}
