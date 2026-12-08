package postgres

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kahooli/hearthport/internal/store"
	"github.com/kahooli/hearthport/internal/store/storetest"
)

// HEARTHPORT_TEST_POSTGRES_URLS is a comma-separated list of servers to test
// against (CI uses PostgreSQL 14 and 18). Each test gets its own schema.
func testURLs(t *testing.T) []string {
	v := os.Getenv("HEARTHPORT_TEST_POSTGRES_URLS")
	if v == "" {
		t.Skip("HEARTHPORT_TEST_POSTGRES_URLS not set")
	}
	return strings.Split(v, ",")
}

var schemaSeq atomic.Int64

func freshSchema(t *testing.T, base string) string {
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	schema := fmt.Sprintf("hp_test_%d_%d", time.Now().UnixNano(), schemaSeq.Add(1))
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c, err := pgx.Connect(context.Background(), base)
		if err == nil {
			c.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
			c.Close(context.Background())
		}
	})
	u, _ := url.Parse(base)
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

func TestContract(t *testing.T) {
	for _, base := range testURLs(t) {
		var version string
		if conn, err := pgx.Connect(context.Background(), base); err == nil {
			conn.QueryRow(context.Background(), "SHOW server_version").Scan(&version)
			conn.Close(context.Background())
		}
		t.Run("pg"+strings.SplitN(version, ".", 2)[0], func(t *testing.T) {
			storetest.Run(t, func(t *testing.T) store.Store {
				s, err := Open(context.Background(), freshSchema(t, base), Options{MaxConns: 8, StartupTimeout: 5 * time.Second})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { s.Close() })
				if err := s.Migrate(context.Background()); err != nil {
					t.Fatal(err)
				}
				return s
			})
		})
	}
}

func TestOpenGivesUpAndHidesPassword(t *testing.T) {
	start := time.Now()
	_, err := Open(context.Background(), "postgres://hp:s3cret-pass@127.0.0.1:1/hp?connect_timeout=1", Options{StartupTimeout: 1500 * time.Millisecond})
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "s3cret-pass") {
		t.Fatalf("password in error: %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("retried too long: %v", d)
	}
	if _, err := Open(context.Background(), "postgres://hp:s3cret-pass@%zz", Options{}); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("bad URL error: %v", err)
	}
}
