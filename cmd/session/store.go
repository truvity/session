package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"atoom.id/common/secretfile"
	"atoom.id/store/postgres"

	"github.com/truvity/session/internal/atoomx"
)

// Which store an installation is on (decisions 0044 and 0064): exactly one of DynamoDB, a store driver over a socket, PostgreSQL in
// this process and, for a developer's local run only, the store in memory.

// maxDSNBytes is far above any connection string; a larger file is the wrong file.
const maxDSNBytes = 64 << 10

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// storeChoice checks that the flags name exactly one store, and that the settings of a store are given with it.
func (f serveFlags) storeChoice() error {
	var given []string
	for _, s := range []struct {
		name string
		set  bool
	}{{"--dynamodb-table", f.table != ""}, {"--store-socket", f.storeSocket != ""}, {"--postgres-dsn-file", f.postgresDSNFile != ""},
		{"--postgres-dsn-env", f.postgresDSNEnv != ""}, {"--memory-store-loses-everything", f.memoryStore}} {
		if s.set {
			given = append(given, s.name)
		}
	}
	switch {
	case len(given) > 1:
		return fmt.Errorf("%s are both given: name one store driver", strings.Join(given, " and "))
	case len(given) == 0:
		return errors.New("--dynamodb-table or --store-socket is required: the store driver in this process, or the socket of one " +
			"(for PostgreSQL in this process, --postgres-dsn-file or --postgres-dsn-env)")
	case f.storeSocket != "" && f.endpoint != "":
		return errors.New("--dynamodb-endpoint is given with --store-socket: it belongs to --dynamodb-table")
	case f.table == "" && f.endpoint != "":
		return errors.New("--dynamodb-endpoint belongs to --dynamodb-table")
	case f.postgresSchema != "" && f.postgresDSNFile == "" && f.postgresDSNEnv == "":
		return errors.New("--postgres-schema belongs to --postgres-dsn-file and --postgres-dsn-env")
	case f.postgresSchema != "" && postgres.CheckSchemaName(f.postgresSchema) != nil:
		return errors.New("--postgres-schema: lower-case letters, digits and '_', not starting with a digit, at most 63")
	case f.postgresDSNEnv != "" && !envName.MatchString(f.postgresDSNEnv):
		// The value is not repeated: it may be the connection string itself, given where the variable's name belongs.
		return errors.New("--postgres-dsn-env takes the NAME of an environment variable that holds the connection string, not the string")
	}
	return nil
}

// refuseMemoryStore is the refusal of the commands that are not `session serve`: a store in the memory of one process holds nothing
// of what another one wrote.
func (f serveFlags) refuseMemoryStore(command string) error {
	if !f.memoryStore {
		return nil
	}
	return fmt.Errorf("--memory-store-loses-everything is for `session serve` on a developer's machine only: %s runs as its own process and "+
		"cannot see that store", command)
}

// realEnvironment are the variables that a platform sets in what it runs: Lambda, Kubernetes, and Amazon ECS with Fargate.
var realEnvironment = []string{"AWS_LAMBDA_FUNCTION_NAME", "AWS_LAMBDA_RUNTIME_API", "KUBERNETES_SERVICE_HOST", "AWS_EXECUTION_ENV",
	"ECS_CONTAINER_METADATA_URI", "ECS_CONTAINER_METADATA_URI_V4"}

// checkMemoryStore refuses the store in memory wherever something says that this is a real installation (decision 0064). Every
// condition has to hold for a developer's local run: nothing marks an installation as a development one, so what is left is to refuse
// each mark of a real one.
func (f serveFlags) checkMemoryStore() error {
	if !f.memoryStore {
		return nil
	}
	refuse := func(why string) error {
		return errors.New("--memory-store-loses-everything is for a developer's local run only and is refused " + why)
	}
	for _, v := range realEnvironment {
		if os.Getenv(v) != "" {
			return refuse("here: " + v + " is set (a Lambda function, a Kubernetes pod or an AWS container)")
		}
	}
	if f.sourceAppConfig != "" {
		return refuse("with --source-appconfig: use --config-dir")
	}
	if kind, err := f.audit.choice(); err != nil || kind != "stdout" {
		return refuse("without --audit-stdout: an audit writer is part of a real installation")
	}
	root, err := f.rootChoice()
	if err != nil {
		return err
	}
	// The process makes the signing pairs itself here, so it needs a root that it may both encrypt and decrypt under, which a key
	// driver over a socket declares to one process only. That leaves the lab root in this process (decision 0065) and a KMS emulator.
	switch {
	case root.Driver == atoomx.DriverLab:
		// The lab root needs no KMS, but a key may still be named on it, and it must not be a real one.
		if (f.kmsEndpoint != "" || f.usesKMSKeys()) && !loopbackURL(f.kmsEndpoint) {
			return refuse("with a key on AWS KMS itself: a KMS emulator on this machine (--kms-endpoint http://127.0.0.1:PORT), or no KMS at all")
		}
	case root.Driver != atoomx.DriverAWSKMS || !loopbackURL(f.kmsEndpoint):
		return refuse("unless the root is the lab root (--root-key lab) or on a KMS emulator on this machine: --root-key awskms with " +
			"--kms-endpoint http://127.0.0.1:PORT")
	}
	for _, l := range []struct{ flag, addr string }{{"--listen", f.listen}, {"--check-grpc", f.checkGRPC}, {"--check-http", f.checkHTTP},
		{"--check-nginx", f.checkNginx}, {"--admin", f.admin}} {
		optional := l.flag == "--check-grpc" || l.flag == "--check-http" || l.flag == "--check-nginx"
		if optional && l.addr == "" {
			continue
		}
		if host, _, err := net.SplitHostPort(l.addr); err != nil || !loopback(host) {
			return refuse(fmt.Sprintf("when %s listens beyond this machine (%q): give a loopback address, such as 127.0.0.1:PORT", l.flag, l.addr))
		}
	}
	return nil
}

// usesKMSKeys says whether --key or --overlap-key names a key on AWS KMS.
func (f serveFlags) usesKMSKeys() bool {
	for _, v := range f.keys {
		if _, spec, _ := strings.Cut(v, "="); spec == atoomx.DriverAWSKMS || strings.HasPrefix(spec, atoomx.DriverAWSKMS+":") {
			return true
		}
	}
	return len(f.overlapKeys) > 0
}

// loopback takes a literal loopback address only: a name, localhost included, is what the resolver says it is.
func loopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func loopbackURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && loopback(u.Hostname())
}

// postgresDSN reads the connection string from the file or the environment variable the flags name. No error holds a byte of it.
func (f serveFlags) postgresDSN() (string, error) {
	var dsn string
	if f.postgresDSNFile != "" {
		b, err := secretfile.Read(f.postgresDSNFile, maxDSNBytes)
		if err != nil {
			return "", fmt.Errorf("--postgres-dsn-file: %w", err)
		}
		dsn = string(b)
	} else {
		dsn = os.Getenv(f.postgresDSNEnv)
	}
	if dsn = strings.TrimSpace(dsn); dsn == "" {
		return "", errors.New("the connection string of PostgreSQL is empty")
	}
	return dsn, nil
}

// schema is the PostgreSQL schema the flags name, or atoom's default.
func (f serveFlags) schema() string { return cmp.Or(f.postgresSchema, postgres.DefaultSchema) }

// openStore mounts the store driver. A test replaces it with the in-process store double.
var openStore = func(ctx context.Context, cfg aws.Config, f serveFlags) (*atoomx.Store, error) {
	switch {
	case f.storeSocket != "":
		slog.Info("store", "driver", "socket", "socket", f.storeSocket)
		return atoomx.StoreSocket(f.storeSocket), nil
	case f.postgresDSNFile != "" || f.postgresDSNEnv != "":
		dsn, err := f.postgresDSN()
		if err != nil {
			return nil, err
		}
		from := "file"
		if f.postgresDSNEnv != "" {
			from = "environment"
		}
		slog.Info("store", "driver", "postgres", "schema", f.schema(), "connection_string_from", from)
		return atoomx.Postgres(ctx, atoomx.PostgresOptions{DSN: dsn, Schema: f.postgresSchema, CheckOnly: f.storeCheckOnly})
	case f.memoryStore:
		return atoomx.Memory()
	}
	return atoomx.DynamoDB(newDynamoDB(cfg, f.endpoint), f.table)
}

// memoryMintEvery is how often `session serve` with the store in memory makes the generations that are missing, as a scheduler does
// for a real installation.
const memoryMintEvery = time.Hour

// startMemoryStore is the start of `session serve` with the store in memory: it says loudly what that means, mounts the store and,
// since no other process can write into it, makes the signing generations itself, now and then every hour. It is the minter of
// `session mint` as it is, with a key client of its own that may only make pairs. The function returned stops the loop and the store.
func startMemoryStore(ctx context.Context, f *serveFlags) (func(), error) {
	slog.Warn("THE STORE IS IN MEMORY: every session, sign-in and signing key is lost when this process stops. " +
		"For a developer's local run only, never for a real installation")
	st, err := atoomx.Memory()
	if err != nil {
		return nil, err
	}
	f.sharedStore = st
	if f.rootKey == atoomx.DriverLab {
		slog.Warn("THE ROOT KEY IS A FILE ON THIS MACHINE (atoom's lab root, --root-key lab): nothing protects --key-dir but its file mode, " +
			"and a copy of it holds the root and the other keys there. The signing pairs are only in memory. NOT FOR REAL USE")
		f.makeLabRoot = true
	}
	minter := *f
	// A site that fails is not the end of the start (decision 0039, D4): the service loads each site on its own, serves those it can,
	// and does not start when one of them has no generation to sign with.
	if err := runMint(ctx, minter, io.Discard); err != nil {
		slog.Error("mint failed", "error", err.Error())
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		t := time.NewTicker(memoryMintEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if err := runMint(ctx, minter, io.Discard); err != nil && ctx.Err() == nil {
				slog.Error("mint failed", "error", err.Error())
			}
		}
	})
	return func() {
		cancel()
		wg.Wait()
		st.Stop()
	}, nil
}
