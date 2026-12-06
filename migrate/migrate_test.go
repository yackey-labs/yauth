package migrate_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/yackey-labs/yauth/migrate"
)

// pgx (Postgres) is the only supported SQL dialect. The suite runs against an
// isolated testcontainers Postgres (its own DB, no shared state) and skips
// gracefully when Docker is unavailable.
func TestMigrateUpIdempotentDown(t *testing.T) {
	ctx := context.Background()
	db := startPostgres(t)

	// Up creates the schema.
	if err := migrate.Run(ctx, db, "pgx"); err != nil {
		t.Fatalf("Run(pgx): %v", err)
	}
	for _, table := range []string{"yauth_users", "yauth_sessions", "yauth_api_keys", "yauth_organizations"} {
		var name string
		if err := db.QueryRowContext(ctx,
			"SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename=$1", table).Scan(&name); err != nil {
			t.Errorf("expected table %s after Up: %v", table, err)
		}
	}

	// Running again is idempotent (goose no-ops when already at latest).
	if err := migrate.Run(ctx, db, "pgx"); err != nil {
		t.Fatalf("Run(pgx) idempotent: %v", err)
	}

	// Down removes every yauth table.
	if err := migrate.Down(ctx, db, "pgx"); err != nil {
		t.Fatalf("Down(pgx): %v", err)
	}
	var count int
	if err := db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM pg_tables WHERE schemaname='public' AND tablename LIKE 'yauth_%'").Scan(&count); err != nil {
		t.Fatalf("count tables: %v", err)
	}
	if count != 0 {
		t.Errorf("expected 0 yauth tables after Down, got %d", count)
	}
}

// startPostgres starts an isolated testcontainers Postgres and returns a
// connection to it, skipping the test when Docker is unavailable.
func startPostgres(t *testing.T) *sql.DB {
	t.Helper()
	ctx := context.Background()
	ctr, err := tcpostgres.Run(ctx, "docker.io/library/postgres:16-alpine",
		tcpostgres.WithDatabase("yauth_migrate_test"),
		tcpostgres.WithUsername("yauth"),
		tcpostgres.WithPassword("yauth"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		t.Skipf("Docker not available; migrate test skipped: %v", err)
	}
	t.Cleanup(func() { _ = ctr.Terminate(ctx) })

	dsn, err := ctr.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("connection string: %v", err)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// Rows written before launch metadata needed vetting: only a client an
// administrator created can be trusted with it. A dynamically registered
// row may have come from an anonymous registration, so it starts unvetted.
func TestMigrateVetsOnlyAdminCreatedClientsLaunchMetadata(t *testing.T) {
	ctx := context.Background()
	db := startPostgres(t)
	p, err := migrate.NewProvider(db, "pgx")
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err := p.UpTo(ctx, 15); err != nil {
		t.Fatalf("up to 15: %v", err)
	}
	for _, row := range []struct {
		clientID string
		dynamic  bool
	}{{"admin-made", false}, {"dynamic", true}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO yauth_oauth2_clients
			(id, client_id, redirect_uris, grant_types, created_at, dynamically_registered, logo_uri)
			VALUES ($1, $1, '[]', '[]', now(), $2, 'https://x.example/logo.png')`, row.clientID, row.dynamic); err != nil {
			t.Fatalf("insert %s: %v", row.clientID, err)
		}
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	for clientID, want := range map[string]bool{"admin-made": true, "dynamic": false} {
		var vetted bool
		if err := db.QueryRowContext(ctx,
			"SELECT launch_metadata_vetted FROM yauth_oauth2_clients WHERE client_id = $1", clientID).Scan(&vetted); err != nil {
			t.Fatalf("read %s: %v", clientID, err)
		}
		if vetted != want {
			t.Errorf("%s: launch_metadata_vetted = %v, want %v", clientID, vetted, want)
		}
	}
}
