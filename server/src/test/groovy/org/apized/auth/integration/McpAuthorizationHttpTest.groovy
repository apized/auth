package org.apized.auth.integration

import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import io.micronaut.context.annotation.Property
import io.micronaut.http.HttpRequest
import io.micronaut.http.HttpResponse
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.exceptions.HttpClientResponseException
import io.micronaut.runtime.server.EmbeddedServer
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import io.micronaut.transaction.TransactionOperations
import jakarta.inject.Inject
import org.apized.auth.api.user.UserRepository
import org.junit.jupiter.api.Test

import java.sql.Connection

import static org.junit.jupiter.api.Assertions.*

@MicronautTest(environments = ['real-session-test'], transactional = false)
@Property(name = 'micronaut.server.port', value = '0')
@Property(name = 'endpoints.all.port', value = '0')
@Property(name = 'datasources.default.url', value = 'jdbc:tc:postgresql:16:///auth')
@Property(name = 'datasources.default.driverClassName', value = 'org.testcontainers.jdbc.ContainerDatabaseDriver')
@Property(name = 'auth.token.secret', value = 'mcp-http-test-secret')
class McpAuthorizationHttpTest {
  @Inject EmbeddedServer server
  @Inject UserRepository users
  @Inject TransactionOperations<Connection> transactions

  private String token(UUID id) {
    JWT.create().withIssuer('apized').withAudience('apized').withSubject(id.toString())
      .withIssuedAt(new Date(System.currentTimeMillis() - 120000))
      .withExpiresAt(new Date(System.currentTimeMillis() + 60000))
      .sign(Algorithm.HMAC256('mcp-http-test-secret'))
  }

  private void execute(String sql, List params) {
    transactions.executeWrite { tx ->
      def statement = tx.connection.prepareStatement(sql)
      try {
        params.eachWithIndex { value, index -> statement.setObject(index + 1, value) }
        statement.executeUpdate()
      } finally {
        statement.close()
      }
      null
    }
  }

  private boolean hasPermission(String table, UUID id, String permission) {
    assert table in ['role', 'user']
    transactions.executeRead { tx ->
      def statement = tx.connection.prepareStatement("select permissions @> cast(? as jsonb) from \"${table}\" where id = ?")
      try {
        statement.setString(1, groovy.json.JsonOutput.toJson([permission]))
        statement.setObject(2, id)
        def result = statement.executeQuery()
        try {
          assertTrue(result.next())
          result.getBoolean(1)
        } finally {
          result.close()
        }
      } finally {
        statement.close()
      }
    }
  }

  private HttpResponse callTool(HttpClient client, String bearer, String tool, String idName, UUID id, String permission) {
    def request = HttpRequest.POST('/mcp', [jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: [name: tool, arguments: [(idName): id.toString(), permission: permission]]])
      .header('Accept', 'application/json, text/event-stream')
    if (bearer != null) request.header('Authorization', 'Bearer ' + bearer)
    try {
      client.toBlocking().exchange(request, String)
    } catch (HttpClientResponseException e) {
      e.response
    }
  }

  private void assertRejected(HttpResponse response) {
    String body = response.body()?.toString() ?: ''
    assertTrue(response.code() >= 400 || body.contains('"error"') || body.contains('"isError":true') || body.contains('"isError" : true'),
      "expected an HTTP or MCP error, got ${response.code()}: ${body}")
  }

  private void assertMutation(HttpClient client, String tool, String table, String idName, UUID id,
                              String permission, String unprivilegedToken, String adminToken, boolean before) {
    assertEquals(before, hasPermission(table, id, permission), "unexpected initial state for ${tool}");
    [[null, 'missing'], ['malformed', 'invalid'], [unprivilegedToken, 'unprivileged']].each { credentials ->
      def response = callTool(client, credentials[0] as String, tool, idName, id, permission)
      assertRejected(response)
      assertEquals(before, hasPermission(table, id, permission), "${credentials[1]} credentials changed persisted permissions for ${tool}")
    }

    def response = callTool(client, adminToken, tool, idName, id, permission)
    assertEquals(200, response.code(), response.body()?.toString())
    assertTrue(response.body()?.toString()?.contains(before ? 'revoked' : 'granted'), response.body()?.toString())
    assertEquals(!before, hasPermission(table, id, permission), "authorized ${tool} must be committed to PostgreSQL")
  }

  @Test
  void grantAndRevokeRequireAuthorizationAndPersistOnlyAuthorizedMutations() {
    UUID roleId = UUID.randomUUID()
    UUID userId = UUID.randomUUID()
    String permission = 'auth.mcp_test.get'
    def admin = users.findByUsername('administrator@apized.org').orElseThrow()
    HttpClient client = HttpClient.create(server.URL)
    try {
      execute('insert into role (id, version, name, permissions) values (?, 0, ?, cast(? as jsonb))',
        [roleId, 'MCP test role', '[]'])
      execute('insert into "user" (id, version, name, username, password, verified, permissions) values (?, 0, ?, ?, ?, true, cast(? as jsonb))',
        [userId, 'MCP test user', "mcp-${userId}@example.org".toString(), 'unused', '[]'])

      assertMutation(client, 'role_grant_permission', 'role', 'roleId', roleId, permission, token(userId), token(admin.id), false)
      assertMutation(client, 'role_revoke_permission', 'role', 'roleId', roleId, permission, token(userId), token(admin.id), true)
      assertMutation(client, 'user_grant_permission', 'user', 'userId', userId, permission, token(userId), token(admin.id), false)
      assertMutation(client, 'user_revoke_permission', 'user', 'userId', userId, permission, token(userId), token(admin.id), true)
    } finally {
      client.close()
      execute('delete from role where id = ?', [roleId])
      execute('delete from "user" where id = ?', [userId])
    }
  }
}
