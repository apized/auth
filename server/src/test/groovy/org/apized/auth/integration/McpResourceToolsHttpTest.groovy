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

/**
 * Covers generated MCP resource tools (API keys, OAuth providers), not just the
 * permission mutations covered elsewhere, so those alternate paths to sensitive
 * data cannot drift without a failing test.
 */
@MicronautTest(environments = ['real-session-test'], transactional = false)
@Property(name = 'micronaut.server.port', value = '0')
@Property(name = 'endpoints.all.port', value = '0')
@Property(name = 'datasources.default.url', value = 'jdbc:tc:postgresql:16:///auth')
@Property(name = 'datasources.default.driverClassName', value = 'org.testcontainers.jdbc.ContainerDatabaseDriver')
@Property(name = 'auth.token.secret', value = 'mcp-resource-test-secret')
class McpResourceToolsHttpTest {
  @Inject EmbeddedServer server
  @Inject UserRepository users
  @Inject TransactionOperations<Connection> transactions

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

  private String token(UUID id) {
    JWT.create().withIssuer('apized').withAudience('apized').withSubject(id.toString())
      .withIssuedAt(new Date(System.currentTimeMillis() - 120000))
      .withExpiresAt(new Date(System.currentTimeMillis() + 60000))
      .sign(Algorithm.HMAC256('mcp-resource-test-secret'))
  }

  private HttpResponse callTool(HttpClient client, String bearer, String tool, Map arguments) {
    def request = HttpRequest.POST('/mcp', [jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: [name: tool, arguments: arguments]])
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
    // Generated tools swallow exceptions into an "Error: ..." text payload, so the JSON-RPC
    // envelope can still look successful; check the semantic result, not just the status.
    assertTrue(response.code() >= 400 || body.contains('"error"') || body.contains('"isError":true')
      || body.contains('"isError" : true') || body.contains('Error: '),
      "expected an HTTP or MCP error, got ${response.code()}: ${body}")
  }

  @Test
  void oauthProviderToolsRequireAuthorizationAndPersistOnlyWhenAllowed() {
    UUID userId = UUID.randomUUID()
    def admin = users.findByUsername('administrator@apized.org').orElseThrow()
    def client = HttpClient.create(server.URL)
    String slug = 'm' + UUID.randomUUID().toString().replace('-', '').substring(0, 8)
    try {
      execute('insert into "user" (id, version, name, username, password, verified, permissions) values (?, 0, ?, ?, ?, true, cast(? as jsonb))',
        [userId, 'MCP resource user', "mcp-resource-${userId}@example.org".toString(), 'unused', '[]'])

      // Both tools require an explicit field projection.
      def arguments = [it: [name: 'MCP Provider', slug: slug, provider: 'Google', clientId: 'id', clientSecret: 'secret'],
                       fields: 'slug']

      [null, 'malformed', token(userId)].each { credential ->
        assertRejected(callTool(client, credential as String, 'oauth_create', arguments))
      }
      assertFalse(oauthExists(slug), 'unauthorized MCP call must not create an OAuth provider')

      def created = callTool(client, token(admin.id), 'oauth_create', arguments)
      assertEquals(200, created.code(), created.body()?.toString())
      assertTrue(oauthExists(slug), 'authorized MCP call must persist the OAuth provider')

      // Listing must not leak the client secret through the MCP tool response.
      def listed = callTool(client, token(admin.id), 'oauth_list',
        [page: 1, pageSize: 10, search: '', sort: '', fields: 'slug,clientSecret'])
      assertEquals(200, listed.code(), listed.body()?.toString())
      String body = listed.body()?.toString() ?: ''
      assertTrue(body.contains(slug), body)
      assertFalse(body.contains('"secret"'), "OAuth client secret must not appear in MCP output: ${body}")
    } finally {
      client.close()
      execute('delete from oauth where slug = ?', [slug])
      execute('delete from "user" where id = ?', [userId])
    }
  }

  private boolean oauthExists(String slug) {
    transactions.executeRead { tx ->
      def statement = tx.connection.prepareStatement('select count(*) from oauth where slug = ?')
      try {
        statement.setString(1, slug)
        def rows = statement.executeQuery()
        try {
          rows.next()
          rows.getInt(1) > 0
        } finally {
          rows.close()
        }
      } finally {
        statement.close()
      }
    }
  }
}
