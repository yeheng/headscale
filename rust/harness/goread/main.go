// Command goread prints a canonical dump of a headscale database, read through
// the original's own database package: `hscontrol/db.OpenAsIs` in read-only
// mode, then the original's typed reads.
//
// It reads either engine: `-db` takes a SQLite file, `-postgres` a DSN of a
// PostgreSQL database. The dump has the same shape on both, so a PostgreSQL
// database the port wrote can be compared against this program the way the
// SQLite one is.
//
// The dump exists so the Rust port of the database layer can be compared
// against the original, both ways:
//
//   - the same database, read by this program and by the Rust dumper, must
//     print the same bytes;
//   - a database the Rust port wrote must read here the way the Rust port
//     meant it.
//
// # Format
//
// One section per line group, sections in a fixed order, rows ordered by their
// first column. A row is `name key=value key=value …`, keys in a fixed order.
//
//   - A string is Go's `encoding/json` string form, so `<`, `>` and `&` are
//     escaped; the Rust side prints the same with `tailcfg_rs::go_json`.
//   - An integer is decimal, a blob is `hex:<hex>`, SQL NULL is `null`.
//   - A datetime is `time:<RFC3339 with nine fractional digits, UTC>`.
//
// The `raw.` sections print what the driver returns for every column, with the
// datetime columns selected as `CAST(col AS TEXT)` so the text the original's
// driver wrote is what is compared. The `typed.` sections print the original's
// own types, where a value Go's type cannot express is printed the way Go
// reports it: a NULL `credentials.reusable` is `false`, a NULL `nodes.created_at`
// is the zero time. `raw.` is what proves the storage, `typed.` what proves the
// decoding.
//
// `nodes.host_info` is the one place where the two sections can legitimately
// differ: `typed.` prints what Go's `encoding/json` writes for the decoded
// `tailcfg.Hostinfo`, while the Rust side keeps the column's text as it is. They
// agree exactly when the stored text is Go's own marshal — the field order of
// `tailcfg.Hostinfo` and its `omitzero` rules — which is what a writer of that
// column has to produce.
//
// # Seeding a PostgreSQL database
//
// `-seed` does not read a database to print it: it creates the schema of the
// `-postgres` database with the original's own migrations and copies the rows
// of the SQLite database it names into it. The tests of the port use it to run
// against PostgreSQL with the rows their SQLite seed holds, so an assertion
// about a value the original wrote means the same thing on either engine.
// Primary keys are copied as they are and every sequence is moved past them;
// `database_versions` comes with the rows, so the database records the release
// that last opened the seed, which is what the original's server checks before
// it serves.
package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"tailscale.com/tailcfg"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
)

// dumpVersion is the first line of a dump; bump it when the format changes, so
// a stale dump is never compared against a fresh one.
const dumpVersion = "goread-dump 1"

const timeLayout = "2006-01-02T15:04:05.000000000Z"

// timeColumns are the columns the original's driver writes as text and reads
// back as a time. Selected as text so the bytes are compared, not a parse.
var timeColumns = map[string]bool{
	"created_at": true,
	"updated_at": true,
	"deleted_at": true,
	"expiry":     true,
	"last_seen":  true,
	"revoked":    true,
	"expiration": true,
	"first_used": true,
}

// rawTable is one table of the `raw.` sections: its columns in dump order and
// the column the rows are ordered by.
type rawTable struct {
	name    string
	columns []string
	order   string
}

var rawTables = []rawTable{
	{
		name: "nodes",
		columns: []string{
			"id", "machine_key", "node_key", "disco_key", "endpoints",
			"host_info", "ipv4", "ipv6", "last_control_address", "hostname",
			"given_name", "user_id", "register_method", "created_by_user_id",
			"tags", "auth_key_id", "ephemeral", "expiry",
			"key_expiry_disabled", "last_seen", "approved_routes",
			"auto_approved_routes", "created_at", "updated_at", "deleted_at",
		},
		order: "id",
	},
	{
		name: "users",
		columns: []string{
			"id", "created_at", "updated_at", "deleted_at", "name",
			"display_name", "email", "provider_identifier", "provider",
			"profile_pic_url",
		},
		order: "id",
	},
	{
		name: "credentials",
		columns: []string{
			"id", "kind", "identifier", "hash", "user_id", "description",
			"scopes", "tags", "reusable", "ephemeral", "used", "last_seen",
			"client_id", "created_at", "expiration", "revoked",
			"created_by_token", "created_by_user_id", "first_used",
		},
		order: "id",
	},
	{
		name:    "policies",
		columns: []string{"id", "created_at", "updated_at", "deleted_at", "data"},
		order:   "id",
	},
	{
		name:    "database_versions",
		columns: []string{"id", "version", "updated_at"},
		order:   "id",
	},
	{
		name:    "migrations",
		columns: []string{"id"},
		order:   "id",
	},
	{
		name:    "sqlite_sequence",
		columns: []string{"name", "seq"},
		order:   "name",
	},
}

func main() {
	path := flag.String("db", "", "path of the SQLite database to read")
	postgres := flag.String("postgres", "", "DSN of the PostgreSQL database to read")
	seed := flag.String("seed",
		"", "copy the rows of this SQLite database into -postgres, whose schema is created first")
	flag.Parse()

	var err error

	switch {
	case *seed != "":
		if *postgres == "" || *path != "" {
			fmt.Fprintln(os.Stderr, "goread: -seed takes -postgres and no -db")
			os.Exit(2)
		}

		err = seedPostgres(*seed, *postgres)
	default:
		if (*path == "") == (*postgres == "") {
			fmt.Fprintln(os.Stderr, "goread: exactly one of -db and -postgres is required")
			os.Exit(2)
		}

		err = run(*path, *postgres)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "goread: %v\n", err)
		os.Exit(1)
	}
}

func run(path, postgres string) error {
	cfg := &types.Config{
		Policy: types.PolicyConfig{Mode: types.PolicyModeDB},
	}

	if postgres != "" {
		pg, err := postgresConfig(postgres)
		if err != nil {
			return err
		}

		cfg.Database = types.DatabaseConfig{
			Type:     types.DatabasePostgres,
			Postgres: pg,
		}
	} else {
		cfg.Database = types.DatabaseConfig{
			Type:   types.DatabaseSqlite,
			Sqlite: types.SqliteConfig{Path: path},
		}
	}

	hsdb, err := db.OpenAsIs(cfg, true)
	if err != nil {
		return fmt.Errorf("opening %s: %w", describe(path, postgres), err)
	}
	defer hsdb.Close()

	pg := postgres != ""

	if pg {
		// The dump compares text the server renders, and a timestamptz renders
		// in the session's time zone. sqlx (the port's driver) fixes every
		// connection at UTC, so this side is pinned the same way: UTC, so a
		// dump does not depend on the server's `timezone` setting, on one
		// connection, so the SET reaches every query. Dropping the idle
		// connections first is what makes "one connection" mean the one the
		// SET ran on: `OpenAsIs` has already run its schema check.
		sqlDB, err := hsdb.DB.DB()
		if err != nil {
			return err
		}

		sqlDB.SetMaxIdleConns(0)
		sqlDB.SetMaxOpenConns(1)
		sqlDB.SetMaxIdleConns(1)

		if err := hsdb.DB.Exec("SET TIME ZONE 'UTC'").Error; err != nil {
			return fmt.Errorf("pinning the session time zone: %w", err)
		}
	}

	out := &strings.Builder{}
	fmt.Fprintln(out, dumpVersion)

	for _, table := range rawTables {
		if err := rawSection(out, hsdb.DB, table, pg); err != nil {
			return fmt.Errorf("raw %s: %w", table.name, err)
		}
	}

	if err := typedNodes(out, hsdb); err != nil {
		return fmt.Errorf("typed nodes: %w", err)
	}

	if err := typedUsers(out, hsdb); err != nil {
		return fmt.Errorf("typed users: %w", err)
	}

	if err := typedPolicy(out, hsdb); err != nil {
		return fmt.Errorf("typed policy: %w", err)
	}

	if err := typedPreAuthKeys(out, hsdb); err != nil {
		return fmt.Errorf("typed preauthkeys: %w", err)
	}

	if err := typedAPIKeys(out, hsdb); err != nil {
		return fmt.Errorf("typed apikeys: %w", err)
	}

	if err := typedOAuthClients(out, hsdb); err != nil {
		return fmt.Errorf("typed oauthclients: %w", err)
	}

	_, err = os.Stdout.WriteString(out.String())

	return err
}

// postgresConfig turns a DSN into the original's PostgreSQL configuration, the
// way the original's own DSN method builds one back: `sslmode=disable` is
// `Ssl=false`, any other `sslmode` is that value, and none leaves the driver's
// default. `host` and `port` in the query select a Unix socket, as libpq does.
func postgresConfig(dsn string) (types.PostgresConfig, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return types.PostgresConfig{}, fmt.Errorf("parsing the PostgreSQL DSN: %w", err)
	}

	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return types.PostgresConfig{}, fmt.Errorf(
			"the PostgreSQL DSN has scheme %q, want postgres", u.Scheme)
	}

	cfg := types.PostgresConfig{
		Host: u.Hostname(),
		Name: strings.TrimPrefix(u.Path, "/"),
		Ssl:  "true",
	}

	if port := u.Port(); port != "" {
		if cfg.Port, err = strconv.Atoi(port); err != nil {
			return types.PostgresConfig{}, fmt.Errorf("parsing the PostgreSQL port %q: %w", port, err)
		}
	}

	if u.User != nil {
		cfg.User = u.User.Username()

		if pass, ok := u.User.Password(); ok {
			cfg.Pass = types.Secret(pass)
		}
	}

	query := u.Query()

	if host := query.Get("host"); host != "" {
		cfg.Host = host
	}

	if port := query.Get("port"); port != "" && cfg.Port == 0 {
		if cfg.Port, err = strconv.Atoi(port); err != nil {
			return types.PostgresConfig{}, fmt.Errorf("parsing the PostgreSQL port %q: %w", port, err)
		}
	}

	switch ssl := query.Get("sslmode"); ssl {
	case "":
	case "disable":
		cfg.Ssl = "false"
	default:
		cfg.Ssl = ssl
	}

	return cfg, nil
}

// describe names the database in an error without the password a DSN may carry.
func describe(path, postgres string) string {
	if postgres == "" {
		return path
	}

	u, err := url.Parse(postgres)
	if err != nil {
		return "postgres"
	}

	return u.Redacted()
}

// seedPostgres creates the PostgreSQL database's schema with the original's own
// migrations, then copies the rows of a SQLite database into it.
//
// The rows travel through the original's own models, so a column the model
// serializes is written the way the original writes it on either engine: JSON
// text stays the same text, a datetime stays the same instant, a `[]byte` stays
// the same bytes. Primary keys are copied as they are, and every sequence is
// moved past them, so a row written afterwards takes the id the original would
// give it.
//
// `migrations` is not copied: it is the ledger of the database the rows land
// in, written by its own migrations. `database_versions` is copied, because it
// is the source's own record of the release that last opened it — and because
// the migrations run here are a tool's, whose build carries no version, so the
// original stamps no row of its own and the database would claim to have been
// opened by nothing.
func seedPostgres(source, dsn string) error {
	ctx := context.Background()

	pg, err := postgresConfig(dsn)
	if err != nil {
		return err
	}

	// The shared constructor migrates and does not take the server lock: a seed
	// database is never the database a server is serving.
	target, err := db.NewHeadscaleDatabaseShared(ctx, &types.Config{
		Policy:   types.PolicyConfig{Mode: types.PolicyModeDB},
		Database: types.DatabaseConfig{Type: types.DatabasePostgres, Postgres: pg},
	})
	if err != nil {
		return fmt.Errorf("creating the schema of %s: %w", describe("", dsn), err)
	}
	defer target.Close()

	seed, err := db.OpenAsIs(&types.Config{
		Policy: types.PolicyConfig{Mode: types.PolicyModeDB},
		Database: types.DatabaseConfig{
			Type:   types.DatabaseSqlite,
			Sqlite: types.SqliteConfig{Path: source},
		},
	}, true)
	if err != nil {
		return fmt.Errorf("opening %s: %w", source, err)
	}
	defer seed.Close()

	// Users, then credentials, then nodes: `credentials.user_id` and
	// `nodes.user_id` point at a user, and `nodes.auth_key_id` at a credential.
	var users []types.User
	if err := seed.DB.Unscoped().Find(&users).Error; err != nil {
		return fmt.Errorf("reading the users of %s: %w", source, err)
	}

	var credentials []types.Credential
	if err := seed.DB.Unscoped().Find(&credentials).Error; err != nil {
		return fmt.Errorf("reading the credentials of %s: %w", source, err)
	}

	var nodes []types.Node
	if err := seed.DB.Unscoped().Find(&nodes).Error; err != nil {
		return fmt.Errorf("reading the nodes of %s: %w", source, err)
	}

	var policies []types.Policy
	if err := seed.DB.Unscoped().Find(&policies).Error; err != nil {
		return fmt.Errorf("reading the policies of %s: %w", source, err)
	}

	var versions []db.DatabaseVersion
	if err := seed.DB.Find(&versions).Error; err != nil {
		return fmt.Errorf("reading the database versions of %s: %w", source, err)
	}

	for _, write := range []struct {
		table string
		rows  any
		count int
	}{
		{"users", &users, len(users)},
		{"credentials", &credentials, len(credentials)},
		{"nodes", &nodes, len(nodes)},
		{"policies", &policies, len(policies)},
	} {
		if write.count == 0 {
			continue
		}

		if err := target.DB.Create(write.rows).Error; err != nil {
			return fmt.Errorf("writing the %s: %w", write.table, err)
		}
	}

	if len(versions) > 0 {
		// The version row says which release last opened the source database,
		// and the database being written here is that database. It is an upsert
		// because a build that does stamp a version may already have written
		// one of its own into the schema it just created; the seed's row is the
		// one the rows below and above came from, so it wins.
		err := target.DB.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "id"}},
			DoUpdates: clause.AssignmentColumns([]string{"version", "updated_at"}),
		}).Create(&versions).Error
		if err != nil {
			return fmt.Errorf("writing the database version: %w", err)
		}
	}

	for _, table := range []string{"users", "credentials", "nodes", "policies"} {
		// A model field whose Go type has no pointer cannot hold a NULL, so the
		// copy wrote a zero value where the seed's row holds nothing — the API
		// key the harness inserts by hand leaves `description`, `client_id` and
		// four flags empty. The rows are what is copied, not an approximation of
		// them, so the NULLs are put back.
		if err := restoreNulls(seed.DB, target.DB, table); err != nil {
			return err
		}

		if err := moveSequence(target.DB, table); err != nil {
			return err
		}
	}

	return nil
}

// restoreNulls puts back the NULLs of the copied rows, a column at a time.
func restoreNulls(seed, target *gorm.DB, table string) error {
	columns, err := seed.Migrator().ColumnTypes(table)
	if err != nil {
		return fmt.Errorf("the columns of %s: %w", table, err)
	}

	for _, column := range columns {
		name := column.Name()

		var ids []uint64

		statement := fmt.Sprintf(`SELECT id FROM "%s" WHERE "%s" IS NULL`, table, name)
		if err := seed.Raw(statement).Scan(&ids).Error; err != nil {
			return fmt.Errorf("%s: %w", statement, err)
		}

		if len(ids) == 0 {
			continue
		}

		update := fmt.Sprintf(`UPDATE "%s" SET "%s" = NULL WHERE id IN ?`, table, name)
		if err := target.Exec(update, ids).Error; err != nil {
			return fmt.Errorf("%s: %w", update, err)
		}
	}

	return nil
}

// moveSequence moves a table's id sequence past the ids the seed copied.
func moveSequence(gdb *gorm.DB, table string) error {
	var sequence sql.NullString

	err := gdb.Raw("SELECT pg_get_serial_sequence(?, 'id')", table).Scan(&sequence).Error
	if err != nil {
		return fmt.Errorf("the id sequence of %s: %w", table, err)
	}

	if !sequence.Valid {
		return nil
	}

	// `false` for is_called: the next id this sequence hands out is the one
	// after the last row copied, not that row's id again.
	statement := fmt.Sprintf(
		`SELECT setval('%s', COALESCE((SELECT max(id) FROM "%s"), 0) + 1, false)`,
		sequence.String, table,
	)

	if err := gdb.Exec(statement).Error; err != nil {
		return fmt.Errorf("moving the id sequence of %s: %w", table, err)
	}

	return nil
}

// hasTable asks the engine's own catalog.
func rawSection(out *strings.Builder, gdb *gorm.DB, table rawTable, postgres bool) error {
	has, err := hasTable(gdb, table.name, postgres)
	if err != nil {
		return err
	}

	fmt.Fprintf(out, "== raw.%s ==\n", table.name)

	if !has {
		fmt.Fprintln(out, "absent")

		return nil
	}

	selected := make([]string, 0, len(table.columns))
	for _, column := range table.columns {
		if timeColumns[column] {
			selected = append(selected, fmt.Sprintf("CAST(%q AS TEXT) AS %q", column, column))

			continue
		}

		selected = append(selected, fmt.Sprintf("%q", column))
	}

	statement := fmt.Sprintf(
		"SELECT %s FROM %q ORDER BY %q",
		strings.Join(selected, ", "), table.name, table.order,
	)

	rows, err := gdb.Raw(statement).Rows()
	if err != nil {
		return fmt.Errorf("%s: %w", statement, err)
	}
	defer rows.Close()

	names, err := rows.Columns()
	if err != nil {
		return err
	}

	for rows.Next() {
		values := make([]any, len(names))
		pointers := make([]any, len(names))

		for i := range values {
			pointers[i] = &values[i]
		}

		if err := rows.Scan(pointers...); err != nil {
			return err
		}

		parts := make([]string, 0, len(names))
		for i, name := range names {
			parts = append(parts, name+"="+rawValue(values[i]))
		}

		fmt.Fprintf(out, "%s %s\n", table.name, strings.Join(parts, " "))
	}

	return rows.Err()
}

func hasTable(gdb *gorm.DB, name string, postgres bool) (bool, error) {
	statement := "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?"
	if postgres {
		statement = "SELECT count(*) FROM pg_catalog.pg_tables " +
			"WHERE schemaname = current_schema() AND tablename = ?"
	}

	var count int64

	err := gdb.Raw(statement, name).Scan(&count).Error
	if err != nil {
		return false, err
	}

	return count > 0, nil
}

// rawValue renders one value the way the driver returned it.
func rawValue(value any) string {
	switch typed := value.(type) {
	case nil:
		return "null"
	case int64:
		return strconv.FormatInt(typed, 10)
	case float64:
		return "float:" + strconv.FormatFloat(typed, 'g', -1, 64)
	case bool:
		return strconv.FormatBool(typed)
	case string:
		return jsonString(typed)
	case []byte:
		return "hex:" + hex.EncodeToString(typed)
	case time.Time:
		return "time:" + typed.UTC().Format(timeLayout)
	default:
		return fmt.Sprintf("unknown:%T", value)
	}
}

func typedNodes(out *strings.Builder, hsdb *db.HSDatabase) error {
	nodes, err := hsdb.ListNodes()
	if err != nil {
		return err
	}

	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })

	fmt.Fprintln(out, "== typed.nodes ==")

	for _, node := range nodes {
		parts := []string{
			"id=" + strconv.FormatUint(uint64(node.ID), 10),
			"machine_key=" + jsonString(node.MachineKey.String()),
			"node_key=" + jsonString(node.NodeKey.String()),
			"disco_key=" + jsonString(node.DiscoKey.String()),
			"endpoints=" + addrPorts(node.Endpoints),
			"host_info=" + hostInfo(node.Hostinfo),
			"ipv4=" + addr(node.IPv4),
			"ipv6=" + addr(node.IPv6),
			"last_control_address=" + addr(node.LastControlAddress),
			"hostname=" + jsonString(node.Hostname),
			"given_name=" + jsonString(node.GivenName),
			"user_id=" + uintPtr(node.UserID),
			"register_method=" + jsonString(node.RegisterMethod),
			"created_by_user_id=" + uintPtr(node.CreatedByUserID),
			"tags=" + stringsList(node.Tags),
			"auth_key_id=" + uint64Ptr(node.AuthKeyID),
			"ephemeral=" + strconv.FormatBool(node.Ephemeral),
			"expiry=" + timePtr(node.Expiry),
			"key_expiry_disabled=" + strconv.FormatBool(node.KeyExpiryDisabled),
			"last_seen=" + timePtr(node.LastSeen),
			"approved_routes=" + prefixes(node.ApprovedRoutes),
			"auto_approved_routes=" + prefixes(node.AutoApprovedRoutes),
			"created_at=" + timeValue(node.CreatedAt),
			"updated_at=" + timeValue(node.UpdatedAt),
			"deleted_at=" + timePtr(node.DeletedAt),
		}

		fmt.Fprintf(out, "node %s\n", strings.Join(parts, " "))
	}

	return nil
}

func typedUsers(out *strings.Builder, hsdb *db.HSDatabase) error {
	users, err := hsdb.ListUsers(nil)
	if err != nil {
		return err
	}

	sort.Slice(users, func(i, j int) bool { return users[i].ID < users[j].ID })

	fmt.Fprintln(out, "== typed.users ==")

	for i := range users {
		user := &users[i]

		parts := []string{
			"id=" + strconv.FormatUint(uint64(user.ID), 10),
			"created_at=" + timeValue(user.CreatedAt),
			"updated_at=" + timeValue(user.UpdatedAt),
			"deleted_at=" + deletedAt(user.DeletedAt),
			"name=" + jsonString(user.Name),
			"display_name=" + jsonString(user.DisplayName),
			"email=" + jsonString(user.Email),
			"provider_identifier=" + nullString(user.ProviderIdentifier),
			"provider=" + jsonString(user.Provider),
			"profile_pic_url=" + jsonString(user.ProfilePicURL),
			"username=" + jsonString(user.Username()),
			"display=" + jsonString(user.Display()),
			"from_identity_provider=" + strconv.FormatBool(user.FromIdentityProvider()),
		}

		fmt.Fprintf(out, "user %s\n", strings.Join(parts, " "))
	}

	return nil
}

func typedPolicy(out *strings.Builder, hsdb *db.HSDatabase) error {
	fmt.Fprintln(out, "== typed.policy ==")

	policy, err := hsdb.GetPolicy()
	if err != nil {
		// No policy at all is the state of a fresh database, and the port has
		// to answer the same way; anything else is a failure to report.
		if isPolicyNotFound(err) {
			fmt.Fprintln(out, "none")

			return nil
		}

		return err
	}

	parts := []string{
		"id=" + strconv.FormatUint(uint64(policy.ID), 10),
		"created_at=" + timeValue(policy.CreatedAt),
		"updated_at=" + timeValue(policy.UpdatedAt),
		"deleted_at=" + deletedAt(policy.DeletedAt),
		"data=" + jsonString(policy.Data),
	}

	fmt.Fprintf(out, "policy %s\n", strings.Join(parts, " "))

	return nil
}

func typedPreAuthKeys(out *strings.Builder, hsdb *db.HSDatabase) error {
	keys, err := hsdb.ListPreAuthKeys()
	if err != nil {
		return err
	}

	sort.Slice(keys, func(i, j int) bool { return keys[i].ID < keys[j].ID })

	fmt.Fprintln(out, "== typed.preauthkeys ==")

	for i := range keys {
		key := &keys[i]

		parts := []string{
			"id=" + strconv.FormatUint(key.ID, 10),
			"prefix=" + jsonString(key.Prefix),
			"hash=" + blob(key.Hash),
			"user_id=" + uintPtr(key.UserID),
			"description=" + jsonString(key.Description),
			"reusable=" + strconv.FormatBool(key.Reusable),
			"ephemeral=" + strconv.FormatBool(key.Ephemeral),
			"used=" + strconv.FormatBool(key.Used),
			"tags=" + stringsList(key.Tags),
			"created_by_token=" + strconv.FormatBool(key.CreatedByToken),
			"created_by_user_id=" + uintPtr(key.CreatedByUserID),
			"first_used=" + timePtr(key.FirstUsed),
			"created_at=" + timePtr(key.CreatedAt),
			"expiration=" + timePtr(key.Expiration),
			"revoked=" + timePtr(key.Revoked),
		}

		fmt.Fprintf(out, "preauthkey %s\n", strings.Join(parts, " "))
	}

	return nil
}

func typedAPIKeys(out *strings.Builder, hsdb *db.HSDatabase) error {
	keys, err := hsdb.ListAPIKeys()
	if err != nil {
		return err
	}

	sort.Slice(keys, func(i, j int) bool { return keys[i].ID < keys[j].ID })

	fmt.Fprintln(out, "== typed.apikeys ==")

	for i := range keys {
		key := &keys[i]

		parts := []string{
			"id=" + strconv.FormatUint(key.ID, 10),
			"prefix=" + jsonString(key.Prefix),
			"hash=" + blob(key.Hash),
			"user_id=" + uintPtr(key.UserID),
			"created_at=" + timePtr(key.CreatedAt),
			"expiration=" + timePtr(key.Expiration),
			"last_seen=" + timePtr(key.LastSeen),
		}

		fmt.Fprintf(out, "apikey %s\n", strings.Join(parts, " "))
	}

	return nil
}

func typedOAuthClients(out *strings.Builder, hsdb *db.HSDatabase) error {
	clients, err := hsdb.ListOAuthClients()
	if err != nil {
		return err
	}

	sort.Slice(clients, func(i, j int) bool { return clients[i].ID < clients[j].ID })

	fmt.Fprintln(out, "== typed.oauthclients ==")

	for i := range clients {
		client := &clients[i]

		parts := []string{
			"id=" + strconv.FormatUint(client.ID, 10),
			"client_id=" + jsonString(client.ClientID),
			"secret_hash=" + blob(client.SecretHash),
			"scopes=" + stringsList(client.Scopes),
			"tags=" + stringsList(client.Tags),
			"description=" + jsonString(client.Description),
			"user_id=" + uintPtr(client.UserID),
			"created_at=" + timePtr(client.CreatedAt),
			"revoked=" + timePtr(client.Revoked),
		}

		fmt.Fprintf(out, "oauthclient %s\n", strings.Join(parts, " "))
	}

	return nil
}

func isPolicyNotFound(err error) bool {
	return err != nil && strings.Contains(err.Error(), "policy not found")
}

func jsonString(text string) string {
	encoded, err := json.Marshal(text)
	if err != nil {
		return "unknown:" + err.Error()
	}

	return string(encoded)
}

func stringsList(list []string) string {
	if list == nil {
		return "null"
	}

	parts := make([]string, 0, len(list))
	for _, item := range list {
		parts = append(parts, jsonString(item))
	}

	return "[" + strings.Join(parts, ",") + "]"
}

func addrPorts(list []netip.AddrPort) string {
	if list == nil {
		return "null"
	}

	parts := make([]string, 0, len(list))
	for _, item := range list {
		parts = append(parts, jsonString(item.String()))
	}

	return "[" + strings.Join(parts, ",") + "]"
}

func prefixes(list []netip.Prefix) string {
	if list == nil {
		return "null"
	}

	parts := make([]string, 0, len(list))
	for _, item := range list {
		parts = append(parts, jsonString(item.String()))
	}

	return "[" + strings.Join(parts, ",") + "]"
}

func hostInfo(info *tailcfg.Hostinfo) string {
	if info == nil {
		return "null"
	}

	encoded, err := json.Marshal(info)
	if err != nil {
		return "unknown:" + err.Error()
	}

	return jsonString(string(encoded))
}

func addr(value *netip.Addr) string {
	if value == nil {
		return "null"
	}

	return jsonString(value.String())
}

func blob(value []byte) string {
	if value == nil {
		return "null"
	}

	return "hex:" + hex.EncodeToString(value)
}

func nullString(value sql.NullString) string {
	if !value.Valid {
		return "null"
	}

	return jsonString(value.String)
}

func uintPtr(value *uint) string {
	if value == nil {
		return "null"
	}

	return strconv.FormatUint(uint64(*value), 10)
}

func uint64Ptr(value *uint64) string {
	if value == nil {
		return "null"
	}

	return strconv.FormatUint(*value, 10)
}

// deletedAt is gorm's soft-delete column: NULL while the row is alive.
func deletedAt(value gorm.DeletedAt) string {
	if !value.Valid {
		return "null"
	}

	return timeValue(value.Time)
}

func timePtr(value *time.Time) string {
	if value == nil {
		return "null"
	}

	return timeValue(*value)
}

func timeValue(value time.Time) string {
	return "time:" + value.UTC().Format(timeLayout)
}
