package org.apized.auth.integration

import org.flywaydb.core.Flyway
import org.junit.jupiter.api.Test
import org.testcontainers.containers.PostgreSQLContainer

import java.sql.DriverManager

import static org.junit.jupiter.api.Assertions.*

/**
 * Exercises the V1.1.1 recovery-code migration against a database that already holds
 * pre-migration rows, which the normal Testcontainers startup path never covers.
 */
class RecoveryMigrationUpgradeTest {

  private static final String MIGRATION_LOCATION = 'classpath:db/migration'

  private static Flyway flyway(String url, String target) {
    def config = Flyway.configure()
      .dataSource(url, 'test', 'test')
      .locations(MIGRATION_LOCATION)
    if (target != null) config = config.target(target)
    config.load()
  }

  @Test
  void upgradingAPopulatedDatabaseInvalidatesLegacyCodesWithoutFailingTheMigration() {
    PostgreSQLContainer postgres = new PostgreSQLContainer('postgres:16')
    postgres.start()
    try {
      String url = postgres.jdbcUrl

      // Bring the schema to the state shipped before recovery expiry existed.
      flyway(url, '1.1.0').migrate()

      UUID legacyUserId = UUID.randomUUID()
      UUID legacyResetUserId = UUID.randomUUID()
      DriverManager.getConnection(url, 'test', 'test').withCloseable { connection ->
        connection.createStatement().withCloseable { statement ->
          statement.execute("""
            insert into "user" (id, version, name, username, password, verified, email_verification_code, password_reset_code)
            values
              ('$legacyUserId', 0, 'Legacy Unverified', 'legacy@example.org', 'unused', false, 'LEGACYVERIFY', null),
              ('$legacyResetUserId', 0, 'Legacy Reset', 'legacyreset@example.org', 'unused', true, null, 'LEGACYRESET')
          """)
        }
      }

      // Applying the new migration must succeed with existing data present.
      def migration = flyway(url, null)
      def applied = migration.migrate()
      assertTrue(applied.migrationsExecuted >= 1, 'the recovery expiry migration must actually run')

      DriverManager.getConnection(url, 'test', 'test').withCloseable { connection ->
        connection.createStatement().withCloseable { statement ->
          ['email_verification_expires_at', 'password_reset_expires_at'].each { column ->
            statement.executeQuery("select count(*) from information_schema.columns where table_name = 'user' and column_name = '${column}'".toString()).withCloseable { rows ->
              rows.next()
              assertEquals(1, rows.getInt(1), "${column} must exist after the upgrade")
            }
          }
          statement.executeQuery('select email_verification_code, email_verification_expires_at, password_reset_code, password_reset_expires_at from "user" order by username'.toString()).withCloseable { rows ->
            rows.next()
            // Ordered by username: legacy@example.org precedes legacyreset@example.org.
            assertEquals('LEGACYVERIFY', rows.getString('email_verification_code'))
            assertNull(rows.getTimestamp('email_verification_expires_at'), 'legacy verification codes must have no expiry')
            rows.next()
            assertEquals('LEGACYRESET', rows.getString('password_reset_code'))
            assertNull(rows.getTimestamp('password_reset_expires_at'), 'legacy reset codes must have no expiry')
          }
        }
      }

      // A second run must be a no-op, so the migration is safe to re-apply on startup.
      assertEquals(0, migration.migrate().migrationsExecuted)
    } finally {
      postgres.stop()
    }
  }
}
