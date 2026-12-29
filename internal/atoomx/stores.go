package atoomx

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"atoom.id/common/call"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
	"atoom.id/store/memory"
	"atoom.id/store/postgres"
)

// The stores linked into the process beside DynamoDB (decision 0064): atoom's store/postgres and, for a developer's local run only,
// its store/memory.

const (
	// postgresWait bounds the whole of the start's work on the server: waiting for one that is not ready, as atoom's own thin main
	// does, and making or checking the tables.
	postgresWait = time.Minute
	// postgresConnectTimeout bounds one connection when the connection string has no connect_timeout: without one, a server that
	// accepts and never answers holds a place of the pool for ever.
	postgresConnectTimeout = 10 * time.Second
	// postgresCloseWait is how long a stop waits for the pool's connections to close.
	postgresCloseWait = 5 * time.Second
)

// PostgresOptions say how to reach PostgreSQL.
type PostgresOptions struct {
	// DSN is a libpq connection string. It is a secret: nothing here logs it or puts it into an error.
	DSN string
	// Schema is the PostgreSQL schema of the store's tables; empty is atoom's default, atoom_store.
	Schema string
	// CheckOnly makes no tables: the start fails when they are not there.
	CheckOnly bool
	// Wait bounds the start's work on the server, the tables checked or made; 0 is a minute.
	Wait time.Duration
	// Client are options of the port's generated client (a test puts an interceptor on it).
	Client []connect.ClientOption
}

// Postgres mounts atoom's store/postgres driver over a connection pool of its own, makes the tables when they are absent (unless
// CheckOnly), and runs the sweeper of expired items until Stop. No error it returns, and no line the driver logs, holds a part of
// the connection string.
func Postgres(ctx context.Context, o PostgresOptions) (*Store, error) {
	schema := o.Schema
	if schema == "" {
		schema = postgres.DefaultSchema
	}
	pool, err := openPool(ctx, o.DSN)
	if err != nil {
		// The message of a parse failure may quote the connection string: none of it is passed on.
		return nil, errors.New("postgres: the connection string does not parse, or names a setting or a file the driver cannot use")
	}
	wait := cmp.Or(o.Wait, postgresWait)
	// The driver's own wait is looked at between attempts only, so the context is what ends an attempt that gets no answer.
	sctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	if o.CheckOnly {
		err = postgres.CheckSchema(sctx, pool, schema)
	} else {
		err = postgres.EnsureSchemaWithin(sctx, pool, schema, wait, func(err error) {
			slog.Warn("postgres is not ready, trying again", "reason", redactPostgres(err).Error())
		})
	}
	if err != nil {
		closePool(pool)
		return nil, redactPostgres(err)
	}
	svc, err := postgres.New(postgres.Options{Pool: pool, Schema: schema, Logger: slog.New(withoutErrorText{slog.Default().Handler()})})
	if err != nil {
		closePool(pool)
		return nil, err
	}
	path, h := svc.Handler()
	st := mountStore(path, h, func(ctx context.Context) { svc.RunSweeper(ctx, postgres.SweepOptions{}) }, o.Client...)
	stop := st.Stop
	st.Stop = func() { stop(); closePool(pool) }
	return st, nil
}

// openPool is atoom's postgres.Open with a bound on each connection.
func openPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := postgres.Settings{DSN: dsn}.PoolConfig()
	if err != nil {
		return nil, err
	}
	if cfg.ConnConfig.ConnectTimeout == 0 {
		cfg.ConnConfig.ConnectTimeout = postgresConnectTimeout
	}
	return pgxpool.NewWithConfig(ctx, cfg)
}

// closePool closes the pool, but does not wait long for it: closing a connection to a server that does not answer takes a while, and
// nothing here depends on its end.
func closePool(pool *pgxpool.Pool) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		pool.Close()
	}()
	select {
	case <-done:
	case <-time.After(postgresCloseWait):
	}
}

// Memory mounts atoom's store/memory driver: a map in this process, which keeps nothing when the process stops. It is for a
// developer's local run: `session serve` refuses it wherever it sees a real installation.
func Memory() (*Store, error) {
	m, err := memory.New(memory.Options{})
	if err != nil {
		return nil, err
	}
	path, h := m.Handler()
	return mountStore(path, h, m.RunSweeper), nil
}

// mountStore mounts a store's handler and runs its sweeper until Stop, which waits for it.
func mountStore(path string, h http.Handler, sweep func(context.Context), opts ...connect.ClientOption) *Store {
	hc, unmount := Mount(path, h)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { sweep(ctx) })
	return &Store{Items: storev1alpha1connect.NewItemServiceClient(hc, "http://store", append(call.ClientOptions(), opts...)...), Stop: func() {
		cancel()
		wg.Wait()
		unmount()
	}}
}

// redactPostgres replaces an error of the driver by one that holds nothing of the connection: pgx's messages name the user, the
// database and the host, and the server's may name them too.
func redactPostgres(err error) error {
	for _, known := range []error{postgres.ErrNoSchema, postgres.ErrFsync, postgres.ErrStandby, postgres.ErrSchemaVersion,
		context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, known) {
			return fmt.Errorf("postgres: %w", known)
		}
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return fmt.Errorf("postgres: the server refused (SQLSTATE %s)", pe.Code)
	}
	var ce *pgconn.ConnectError
	if errors.As(err, &ce) {
		return errors.New("postgres: cannot connect to the server")
	}
	return errors.New("postgres: the server cannot be used (details are withheld: they may quote the connection settings)")
}

// withoutErrorText drops the text of the attribute error from the driver's lines, which may quote the connection; the method and the
// SQLSTATE stay.
type withoutErrorText struct{ slog.Handler }

func (w withoutErrorText) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "error" {
			a = slog.String("error", "withheld: it may quote the connection settings")
		}
		out.AddAttrs(a)
		return true
	})
	return w.Handler.Handle(ctx, out)
}

func (w withoutErrorText) WithAttrs(as []slog.Attr) slog.Handler {
	return withoutErrorText{w.Handler.WithAttrs(as)}
}

func (w withoutErrorText) WithGroup(n string) slog.Handler {
	return withoutErrorText{w.Handler.WithGroup(n)}
}
