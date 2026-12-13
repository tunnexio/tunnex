package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tunnexio/tunnex/apps/api/internal/backup"
	"github.com/tunnexio/tunnex/apps/api/internal/crypto"
	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

func manifestTestSealer(t *testing.T) *crypto.Sealer {
	t.Helper()
	sealer, err := crypto.NewSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return sealer
}

// BKP-UX-1 D5: a manifest used to record schema version 0 when the database
// could not be read, and the backup was refused only at restore time. Now the
// manifest is refused when it is taken, and nothing is written.
func TestManifestRefusesAnUnreachableDatabase(t *testing.T) {
	var out bytes.Buffer
	dsn := "postgres://tunnex:s3cret-password@127.0.0.1:1/tunnex?sslmode=disable&connect_timeout=2"
	err := writeManifest(context.Background(), dsn, manifestTestSealer(t), "note", "", &out)
	if err == nil || out.Len() != 0 {
		t.Fatalf("manifest written without a readable database: %v, %q", err, out.String())
	}
	if !strings.Contains(err.Error(), "could not read the database") {
		t.Fatalf("refusal does not say why: %v", err)
	}
	if strings.Contains(err.Error(), "s3cret-password") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("refusal discloses the connection: %v", err)
	}
	out.Reset()
	if err = writeManifest(context.Background(), "", manifestTestSealer(t), "", "", &out); err == nil || out.Len() != 0 {
		t.Fatalf("manifest written without a database address: %v", err)
	}
}

func TestManifestRecordsOnlyACleanSchema(t *testing.T) {
	ctx, pool := testpostgres.New(t)
	dsn := pool.Config().ConnString()
	sealer := manifestTestSealer(t)
	latest, err := supportedSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	refused := func(want string) {
		t.Helper()
		var out bytes.Buffer
		err := writeManifest(ctx, dsn, sealer, "note", "", &out)
		if err == nil || out.Len() != 0 {
			t.Fatalf("manifest written: %v, %q", err, out.String())
		}
		if !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), dsn) {
			t.Fatalf("refusal = %v, want %q", err, want)
		}
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}

	var out bytes.Buffer
	dump := strings.Repeat("a", 64)
	if err := writeManifest(ctx, dsn, sealer, "note", dump, &out); err != nil {
		t.Fatal(err)
	}
	m, err := backup.Read(&out)
	if err != nil {
		t.Fatal(err)
	}
	if m.SchemaVersion != int64(latest) || m.Note != "note" || m.DumpSHA256 != dump {
		t.Fatalf("manifest = %+v, want schema %d", m, latest)
	}
	if err := backup.Verify(m, sealer); err != nil {
		t.Fatal(err)
	}
	if err := validateBackupSchemaVersion(m.SchemaVersion); err != nil {
		t.Fatal(err)
	}

	exec("UPDATE schema_migrations SET dirty=true")
	refused("migration did not finish")
	exec("UPDATE schema_migrations SET dirty=false, version=0")
	refused("could not read the database")
	exec("DELETE FROM schema_migrations")
	refused("could not read the database")
	exec("DROP TABLE schema_migrations")
	refused("could not read the database")
}
