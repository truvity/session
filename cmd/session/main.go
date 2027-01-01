// Command session is the session service: the sign-in paths and the check, for Envoy over gRPC (--check-grpc) and HTTP
// (--check-http) and for nginx's auth_request (--check-nginx), with the exchange client and the identity header for the route modes exchange and identity-header.
// One installation serves one site, or several as its tenants (decision 0039): --site NAME, repeatable, names them, and a request
// finds its site by the host the proxy routed on. Without --site the installation is the one site of the document site.
// On AWS Lambda, the sign-in function is `session serve` behind the Lambda Web Adapter (decision 0012), and the API Gateway
// authorizer is `session authorizer`, a native Go handler of the same check (decision 0014). `session serve`, `session mint` and
// `session authorizer` harden their process (atoom's common/harden) after their flags are checked and before they read anything,
// and do not start when a step fails (decision 0052). On AWS Lambda, `serve` and `authorizer` go on without the one step that
// Lambda refuses only with --allow-memory-read-by-same-user (decision 0066).
//
//	session serve --config-dir DIR|--source-appconfig APP/ENV[/PROFILE] --dynamodb-table NAME|--store-socket PATH|--postgres-dsn-file FILE|--postgres-dsn-env NAME|--memory-store-loses-everything [--site NAME ... --installation NAME]
//	              --root-installation STRING --root-key awskms[:KEY]|socket|lab (lab: serve on the store in memory only, decision 0065)
//	              [--key-dir DIR] [--key-socket PATH] [--key [SITE/]SLOT=DRIVER[:KEY] ...] [--anchor-client-assertion SITE ...] [--overlap-key [SITE/]PURPOSE=awskms:KEY ...]
//	              --audit-socket PATH|--audit-nats URL ...|--audit-sqs QUEUE_URL|--audit-stdout [flags]
//	session mint [the flags of serve, without the audit and listener flags]   make the signing generations that are missing (a one-shot command that a scheduler runs; decision 0052)
//	session authorizer --config-dir DIR|--source-appconfig APP/ENV[/PROFILE] --dynamodb-table NAME [...]   the API Gateway Lambda authorizer (a Lambda function only)
//	session ring show [--ring-site NAME] [serve flags]           the signing keys' rings (decisions 0038, 0039 and 0052)
//	session ring revoke --purpose PURPOSE --kid KID [--ring-site NAME] [serve flags]  revoke one signing key, at once and for good
//	session data-keys rotate [--rotate-site NAME] [--time-limit 5m] [serve flags]  make a new data key for what the sites seal; what is sealed still opens (decision 0077)
//	session site erase --erase-site NAME [--confirm NAME] [serve flags]  offboard a site: a dry run, or with --confirm erase its seal scope and its store items (decision 0039, D9)
//	session check --site FILE [--site FILE ...]  validate site files (plain YAML), and that no host or name is used twice
//	session purposes [--installation NAME] --site NAME ... [--site-file FILE ...] [--data-keys under-root --root-for mint|serve] [--slot PURPOSE=HH ...]    the key purposes a key driver over a socket declares (decision 0044)
//	session from-securitypolicy [--out-dir DIR] FILE...          Envoy Gateway's oidc/jwt SecurityPolicy to a site file and its manifests (decision 0041)
//	session catalogue [--release V]  the payload of session's AuditCatalogue, for the release V (this binary's by default)
//	session version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/appconfigdata"
	awsdynamodb "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	awssqs "github.com/aws/aws-sdk-go-v2/service/sqs"

	"atoom.id/common/harden"
	"atoom.id/common/place"
	"atoom.id/otel"
	"atoom.id/transport/gen/atoom/transport/v1alpha1/transportv1alpha1connect"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/site"
	"github.com/truvity/session/internal/telemetry"
)

// version is session's release, a semantic version: the audit records name it (metadata.product.version).
var version = "0.0.0-dev"

func main() {
	slog.SetDefault(slog.New(quietRefusals{logHandler}))
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "authorizer":
		err = authorizer(os.Args[2:])
	case "mint":
		err = mint(os.Args[2:], os.Stdout)
	case "ring":
		err = ring(os.Args[2:], os.Stdout)
	case "data-keys":
		err = dataKeysCommand(os.Args[2:], os.Stdout)
	case "site":
		err = siteCommand(os.Args[2:], os.Stdout)
	case "check":
		err = check(os.Args[2:])
	case "purposes":
		err = purposesCmd(os.Args[2:], os.Stdout)
	case "catalogue":
		err = catalogue(os.Args[2:], os.Stdout)
	case "from-securitypolicy":
		err = fromSecurityPolicy(os.Args[2:], os.Stdin, os.Stdout)
	case "version", "--version":
		fmt.Println(version)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "session:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: session serve|mint|authorizer|ring|data-keys|site|check|catalogue|purposes|from-securitypolicy|version (session <command> -h for its flags)")
	os.Exit(2)
}

// check validates site files (decision 0039, D5): each file on its own, and then together, so that a host or a site name used
// twice is found before a start refuses both sites.
func check(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	var paths listFlag
	fs.Var(&paths, "site", "a site file to validate (plain YAML); repeatable: the files of one installation are checked together")
	_ = fs.Parse(args)
	if len(paths) == 0 {
		return errors.New("check: --site FILE is required")
	}
	var files []*site.File
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // G304: the file the operator names
		if err != nil {
			return err
		}
		doc, err := site.Plain(b)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		f, err := site.Parse(doc)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		files = append(files, f)
	}
	if err := site.Distinct(files); err != nil {
		return err
	}
	if len(files) == 1 {
		fmt.Println("site file ok")
	} else {
		fmt.Printf("%d site files ok\n", len(files))
	}
	return nil
}

// catalogue writes the payload of session's AuditCatalogue document to w (decision 0036): the action table and its schemas for
// one release. The deployment publishes it as it is, a plain document, from its source to the writer of its environment: nothing
// signs it (decision 0051).
func catalogue(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("catalogue", flag.ExitOnError)
	release := fs.String("release", version, "the newest release the catalogue covers, a semantic version")
	_ = fs.Parse(args)
	if fs.NArg() != 0 {
		return fmt.Errorf("catalogue: unexpected arguments %q", fs.Args())
	}
	b, err := audit.Catalogue(*release)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

type serveFlags struct {
	// sites are the sites the installation serves (--site, decision 0039); none is the installation of one site, the document
	// site. installation is its name (--installation); siteMaxInflight the cap of checks in flight of each site.
	sites                      listFlag
	installation               string
	siteMaxInflight            int
	configDir, sourceAppConfig string
	keyDir, auditScope         string
	table, endpoint            string
	storeSocket, keySocket     string
	// postgresDSNFile or postgresDSNEnv selects PostgreSQL in this process, in the schema postgresSchema; memoryStore the store in
	// memory of a developer's local run (decision 0064). storeCheckOnly makes no tables. sharedStore is a store already mounted, which
	// the installation uses and does not close.
	postgresDSNFile, postgresDSNEnv  string
	postgresSchema                   string
	memoryStore, storeCheckOnly      bool
	sharedStore                      *atoomx.Store
	listen, admin                    string
	checkGRPC, checkHTTP, checkNginx string
	storeTimeout, exchangeTimeout    time.Duration
	keys                             listFlag
	kmsAliasPrefix, kmsEndpoint      string
	audit                            auditFlags
	// rootInstallation is the installation of the root's encryption context, as the platform pins it, used verbatim (decision 0052).
	// rootKey is the driver of the root: awskms, awskms:KEY, socket or, on a developer's local run, lab. anchorSites are the sites whose client assertion is on one
	// anchor key; overlapKeys are the keys of the retired slots whose public keys the JWKS still publishes (the switch).
	rootInstallation, rootKey string
	anchorSites, overlapKeys  listFlag
	// actorTokenFile is the workload's own token, the actor token of a delegated exchange (decision 0058).
	actorTokenFile string
	// wraps and entries are the stage of an installation (--wraps, --entries; decision 0068), "" being the default, proven;
	// revokedKids are the kids that are always refused (--revoked-kid).
	wraps, entries string
	revokedKids    listFlag
	// dataKeys says where the data keys lie (--data-keys, decision 0073), "" being the default, wrapped.
	dataKeys string
	// clock is the time of the seal and token blocks; nil is time.Now, and on Lambda the wall clock alone (build). Set by tests.
	clock func() time.Time
	// opensPairs is set by the authorizer: its start tries to open the pairs that sign now (decision 0075).
	opensPairs bool
	// makeLabRoot lets the local run of `session serve` make the lab root that --root-key lab names (decision 0065).
	makeLabRoot bool
	// harden is what `serve` and `authorizer` accept of the process hardening (--allow-memory-read-by-same-user, decision 0066);
	// memoryReadable is set when the start went on without the step, and then no key on the software driver is opened.
	harden         harden.Options
	memoryReadable bool
	// otel holds --otel-allow-plain-http; telemetry is what startTelemetry connected, nil in a command that has none (decision 0071).
	otel      otel.Options
	telemetry *telemetry.Telemetry
}

// auditFlags are the start-up switches of the audit transport (decisions 0024 and 0032): exactly one place for the records.
type auditFlags struct {
	socket string // --audit-socket: the emit socket of a transport driver (transport-spool)
	stdout bool   // --audit-stdout: JSON lines on stdout, for local development
	sqs    string // --audit-sqs: the FIFO queue of atoom's Go transport/sqs, in this process
	nats   audit.NATSOptions
}

// listFlag is a flag that may be given more than once.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// commonFlags are the flags of every command that runs the check: the site, the drivers of the ports, audit and the timeouts.
func commonFlags(fs *flag.FlagSet, f *serveFlags) {
	fs.Var(&f.sites, "site", "a site of this installation (decision 0039), repeatable: its site file is the document site-NAME (site-NAME.jws under "+
		"--config-dir). Without --site the installation is the one site of the document site, answering whatever host arrives")
	fs.StringVar(&f.installation, "installation", "", "the installation's name: the seal block's installation is session/NAME, the wrapping key's purpose is wrapping-NAME and its "+
		"alias alias/<kms-alias-prefix>/NAME/wrapping. Required with two or more sites; with one it is the site's name")
	fs.IntVar(&f.siteMaxInflight, "site-max-inflight", 0, "the most checks in flight for one site; a site over it answers 503 for its own requests only. "+
		"0 is no cap")
	fs.StringVar(&f.configDir, "config-dir", "", "the directory of the source port's file driver: site.jws (the site file, YAML) or, with --site, "+
		"site-NAME.jws, and the policy document (plain YAML and plain JSON: nothing is signed); refused with --source-appconfig")
	fs.StringVar(&f.sourceAppConfig, "source-appconfig", "", "APP/ENV/PROFILE: read the documents through atoom's AWS AppConfig driver in this process, "+
		"from the application APP and its environment ENV; the site file is the configuration profile PROFILE, every other document the profile of its name; "+
		"with --site it is APP/ENV, and the site file of NAME is the profile site-NAME; refused with --config-dir")
	fs.StringVar(&f.keyDir, "key-dir", "", "the state directory of the software key driver (mode 0700); required when a key purpose is on it, and for --root-key lab")
	fs.Var(&f.keys, "key", "the key driver of a key slot (wrapping, and client-assertion-a for a site named by --anchor-client-assertion): "+
		"[SITE/]SLOT=software, [SITE/]SLOT=awskms (the KMS key under the alias alias/<kms-alias-prefix>/<site>/SLOT, the wrapping "+
		"key's alias/<kms-alias-prefix>/<installation>/wrapping) or [SITE/]SLOT=awskms:KEY (a KMS key ID, key ARN or alias name); "+
		"repeatable; a slot that is not named is on software, or on the socket when --key-socket is given. Without SITE/ a value is for that slot of every site, and a :KEY needs SITE/ when "+
		"there are several sites, because a key is one site's; wrapping takes no site. The four signing slots of decisions 0038 and 0050 are "+
		"retired (decision 0052): the signing keys are wrapped rings under --root-key")
	fs.StringVar(&f.rootInstallation, "root-installation", "", "the installation of the root key's encryption context, exactly as the platform's key policy names it "+
		"(for example test/example-session-acme), used verbatim and never derived from --installation or a site; required wherever a wrapped "+
		"signing ring is read or made (serve, mint, authorizer, ring)")
	fs.StringVar(&f.rootKey, "root-key", "", "the driver of the installation's root key, the symmetric key that wraps the signing pairs: awskms (the KMS key under the alias "+
		"alias/<kms-alias-prefix>/<installation>/root), awskms:KEY (a KMS key ID, key ARN or alias name) or socket (a key driver over --key-socket that "+
		"declares the root purpose, see the command session purposes); lab (atoom's lab root, a file in --key-dir that session serve makes: NOT FOR REAL USE, "+
		"accepted only with --memory-store-loses-everything, decision 0065); software is refused: the software driver inside session holds no root "+
		"(a key/software driver of its own over --key-socket, with atoom's lab root, is for development and tests only). serve, authorizer and ring "+
		"may only decrypt under it and mint may only make pairs under it, whatever the key policy says")
	fs.StringVar(&f.dataKeys, "data-keys", dataKeysWrapped, "where the data keys lie (decision 0073): wrapped (the default: under the wrapping "+
		"key) or under-root (under the root, with no wrapping key; serve, authorizer and ring then also make data keys under the root). "+
		"The same on every process of the installation; to switch, empty the store (docs/key-rotation.md)")
	fs.StringVar(&f.wraps, "wraps", wrapsProven, "the form of wrap of the data keys: proven (the default, and what a new installation uses) or first-form "+
		"(only while an installation that holds data of an earlier release moves, docs/key-rotation.md). The same on every process of the installation")
	fs.StringVar(&f.entries, "entries", entriesProven, "which entries of the signing rings are accepted: proven (the default) or unproven "+
		"(only while such an installation moves); proven needs --wraps proven. The same on every process of the installation")
	fs.Var(&f.revokedKids, "revoked-kid", "a kid that is always refused: not published, not verified, not signed with; "+
		"repeatable; give the same on every process of the installation")
	fs.Var(&f.anchorSites, "anchor-client-assertion", "a site whose client assertion stays on one anchor key (client-assertion-a, a key of the key port that never "+
		"rotates), because its issuer holds the key inline in a static registration and cannot follow a key set; repeatable. The named exception of "+
		"decision 0052: it ends when the site's issuer can read a key set. A site not named has its client assertion on a daily wrapped ring")
	fs.Var(&f.overlapKeys, "overlap-key", "[SITE/]PURPOSE=awskms:KEY: the KMS key of a retired slot of PURPOSE (client-assertion, identity-header), whose public key "+
		"/_session/jwks still publishes, as a key that signs nothing, for the one release of the switch (decision 0052); repeatable; a key is one site's, so "+
		"SITE/ is required unless the installation has one site. Remove it after the overlap")
	fs.StringVar(&f.kmsAliasPrefix, "kms-alias-prefix", "", "the alias prefix of the KMS keys of --key SLOT=awskms; empty is session")
	fs.StringVar(&f.kmsEndpoint, "kms-endpoint", "", "an AWS KMS endpoint other than AWS's")
	fs.StringVar(&f.audit.socket, "audit-socket", "", "the emit socket of atoom's transport port (a transport driver such as transport-spool: DIR/emit.sock), "+
		"to the audit writer; exactly one of --audit-socket, --audit-nats, --audit-sqs and --audit-stdout")
	fs.StringVar(&f.audit.nats.URL, "audit-nats", "", "the NATS server or servers (comma separated) of atoom's NATS JetStream transport driver, in this process, "+
		"to the audit writer; with --audit-nats-stream and --audit-nats-subject; exactly one of the four audit switches")
	fs.StringVar(&f.audit.nats.Stream, "audit-nats-stream", "", "the JetStream stream of the audit log, made by the deployment (with --audit-nats)")
	fs.StringVar(&f.audit.nats.Subject, "audit-nats-subject", "", "the subject the records are published to, which the stream captures (with --audit-nats)")
	fs.StringVar(&f.audit.nats.Creds, "audit-nats-creds", "", "a NATS credentials file, a user JWT and its seed (with --audit-nats); refused with --audit-nats-token-file")
	fs.StringVar(&f.audit.nats.TokenFile, "audit-nats-token-file", "", "a file holding the token to present to NATS, read at every connect (with --audit-nats)")
	fs.StringVar(&f.audit.nats.TLSCA, "audit-nats-tls-ca", "", "a PEM file of the CAs that sign the NATS server's certificate (with --audit-nats)")
	fs.StringVar(&f.audit.sqs, "audit-sqs", "", "the URL of the SQS FIFO queue (ending in .fifo) of atoom's SQS transport driver, in this process, "+
		"to the audit writer: the switch of a Lambda function; exactly one of the four audit switches")
	fs.BoolVar(&f.audit.stdout, "audit-stdout", false, "write each security-audit record as one JSON line to stdout, for local development: "+
		"no writer receives them; exactly one of the four audit switches")
	fs.StringVar(&f.auditScope, "audit-scope", "", "the scope of the security-audit log, a label of the installation (unset is local): "+
		"1 to 64 letters, digits, '.', '_' or '-', starting with a letter or digit; nothing in session decides by its value")
	fs.StringVar(&f.table, "dynamodb-table", "", "the DynamoDB table of the store driver; exactly one store: --dynamodb-table, --store-socket, --postgres-dsn-file, "+
		"--postgres-dsn-env or (session serve on a developer's machine only) --memory-store-loses-everything")
	fs.StringVar(&f.storeSocket, "store-socket", "", "the UNIX socket of a store driver that runs as a process of its own (atoom's store-rqlite serve --socket), "+
		"in place of a store driver in this process (decision 0044)")
	fs.StringVar(&f.postgresDSNFile, "postgres-dsn-file", "", "a file holding the PostgreSQL connection string (libpq keyword/value or URL): "+
		"atoom's store/postgres driver in this process (decision 0064). The string is never a flag value and is never logged")
	fs.StringVar(&f.postgresDSNEnv, "postgres-dsn-env", "", "the NAME of an environment variable holding the PostgreSQL connection string, "+
		"in place of --postgres-dsn-file")
	fs.StringVar(&f.postgresSchema, "postgres-schema", "", "the PostgreSQL schema of the store's tables; empty is atoom_store. One installation per schema")
	fs.BoolVar(&f.memoryStore, "memory-store-loses-everything", false, "keep the store in the memory of this process, which loses every session and "+
		"signing key when it stops: for session serve on a developer's machine only, refused wherever a real installation shows (decision 0064)")
	fs.StringVar(&f.keySocket, "key-socket", "", "the UNIX socket of a key driver that runs as a process of its own (atoom's key/software or key/yubikeypiv thin main): "+
		"every key slot that --key does not name is on it, and --key SLOT=socket names one; the driver must declare the purposes that the command session purposes prints; "+
		"session is one more client of it and holds no key (decision 0044)")
	fs.StringVar(&f.endpoint, "dynamodb-endpoint", "", "a DynamoDB endpoint other than AWS's (DynamoDB Local)")
	fs.StringVar(&f.actorTokenFile, "actor-token-file", "", "a file holding this workload's own token for the issuer (such as a projected ServiceAccount token whose "+
		"audience is the issuer), read at every delegated exchange; required when a route has bearer.delegation: true (decision 0058)")
	fs.DurationVar(&f.storeTimeout, "store-timeout", core.DefaultStoreTimeout, "the timeout of every store call; shorter than the proxy's timeout for the check")
	fs.DurationVar(&f.exchangeTimeout, "exchange-timeout", core.DefaultExchangeTimeout,
		"the bound of a check's token exchange (lock, refresh, issuer call); store timeout plus this is shorter than the proxy's timeout for the check")
	f.otel.Register(fs)
}

func (f serveFlags) required() error {
	if _, err := f.sourceChoice(); err != nil {
		return err
	}
	if err := f.storeChoice(); err != nil {
		return err
	}
	if err := f.keyChoice(); err != nil {
		return err
	}
	if _, err := f.siteNames(); err != nil {
		return err
	}
	if f.siteMaxInflight < 0 {
		return errors.New("--site-max-inflight is not negative")
	}
	return f.auditScopeChoice()
}

// wrappedRequired holds the flags of a command that reads or makes the wrapped signing rings (decision 0052): the installation of
// the root's encryption context, exactly as the platform pins it, and the driver of the root. It refuses to start without them.
func (f serveFlags) wrappedRequired() error {
	if f.rootInstallation == "" {
		return errors.New("--root-installation is required: the installation of the root key's encryption context, exactly as the platform's key " +
			"policy names it (for example test/example-session-acme); it is used verbatim and is never derived from --installation or a site")
	}
	if n := len(f.rootInstallation); n > 1024 || strings.ContainsFunc(f.rootInstallation, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return errors.New("--root-installation: 1 to 1024 printable ASCII characters, no space")
	}
	if _, err := f.rootChoice(); err != nil {
		return err
	}
	if err := f.dataKeysChoice(); err != nil {
		return err
	}
	if err := f.stageChoice(); err != nil {
		return err
	}
	f.warnUnfinished()
	names, err := f.siteNames()
	if err != nil {
		return err
	}
	for _, s := range f.anchorSites {
		if len(names) > 0 && !slices.Contains(names, s) {
			return fmt.Errorf("--anchor-client-assertion %q is not a site of this installation (%s)", s, strings.Join(names, ", "))
		}
	}
	return nil
}

// rootChoice is the key driver of the installation's root that --root-key selects: AWS KMS, a key driver over a socket that
// declares one, or atoom's lab root (record 0049, development and lab hosts only). The lab root is turned on in this process only
// with the store in memory (decision 0065), so it is refused wherever that store is: the other commands, and each mark of a real
// installation that checkMemoryStore knows. The software driver session links holds no root otherwise.
func (f serveFlags) rootChoice() (atoomx.KeyChoice, error) {
	driver, key, hasKey := strings.Cut(f.rootKey, ":")
	switch driver {
	case "":
		return atoomx.KeyChoice{}, errors.New("--root-key is required: awskms, awskms:KEY or socket (the driver of the installation's root key); " +
			"lab only for `session serve` with --memory-store-loses-everything")
	case atoomx.DriverLab:
		switch {
		case hasKey:
			return atoomx.KeyChoice{}, errors.New("--root-key: the lab root takes no key (its file is in --key-dir)")
		case !f.memoryStore:
			return atoomx.KeyChoice{}, errors.New("--root-key lab is for a developer's local run only: `session serve` with --memory-store-loses-everything")
		case f.keyDir == "":
			return atoomx.KeyChoice{}, errors.New("--root-key lab needs --key-dir")
		}
		return atoomx.KeyChoice{Driver: driver}, nil
	case atoomx.DriverAWSKMS:
		if hasKey && key == "" {
			return atoomx.KeyChoice{}, errors.New("--root-key: an empty KMS key")
		}
		return atoomx.KeyChoice{Driver: driver, Key: key}, nil
	case atoomx.DriverSocket:
		if hasKey {
			return atoomx.KeyChoice{}, errors.New("--root-key: the socket driver takes no key (it holds the root purpose it declares)")
		}
		if f.keySocket == "" {
			return atoomx.KeyChoice{}, errors.New("--root-key socket needs --key-socket")
		}
		return atoomx.KeyChoice{Driver: driver}, nil
	case atoomx.DriverSoftware:
		return atoomx.KeyChoice{}, errors.New("--root-key software: the software driver inside session holds no root; the root is on AWS KMS (awskms) or on a key " +
			"driver over a socket that declares it (socket); lab only for `session serve` with --memory-store-loses-everything")
	}
	return atoomx.KeyChoice{}, fmt.Errorf("--root-key %q: unknown driver (awskms, awskms:KEY or socket; lab only for `session serve` with "+
		"--memory-store-loses-everything)", f.rootKey)
}

// keyChoice refuses a --key SLOT=socket without the socket to dial. --key-socket makes the socket the driver of every slot --key
// does not name.
func (f serveFlags) keyChoice() error {
	if f.keySocket != "" {
		return nil
	}
	for _, v := range f.keys {
		if _, spec, _ := strings.Cut(v, "="); spec == atoomx.DriverSocket {
			return fmt.Errorf("--key %q is on the socket driver and --key-socket is not given", v)
		}
	}
	return nil
}

// siteNames are the names given with --site, each a valid site name once. Empty is the installation of one site that is named by
// its site file (decision 0039, D5).
func (f serveFlags) siteNames() ([]string, error) {
	seen := map[string]bool{}
	for _, n := range f.sites {
		if !core.ValidSiteName(n) {
			return nil, fmt.Errorf("--site %q: 1 to 32 lower-case letters, digits and '-'", n)
		}
		if seen[n] {
			return nil, fmt.Errorf("--site %q is given twice", n)
		}
		seen[n] = true
	}
	if f.installation != "" && !core.ValidSiteName(f.installation) {
		return nil, fmt.Errorf("--installation %q: 1 to 32 lower-case letters, digits and '-'", f.installation)
	}
	if len(f.sites) > 1 && f.installation == "" {
		return nil, errors.New("--installation is required with two or more --site: the installation has a name of its own")
	}
	return slices.Clone(f.sites), nil
}

// siteDocument is the name of a site's site file in the source port: site for the one site of an installation without --site,
// site-NAME for a site named by --site (decision 0039, D5).
func (f serveFlags) siteDocument(name string) string {
	if len(f.sites) == 0 {
		return atoomx.SiteDocument
	}
	return atoomx.SiteDocument + "-" + name
}

// sourceChoice is the driver of the source port that the flags select (decision 0032): exactly one of --config-dir and
// --source-appconfig.
func (f serveFlags) sourceChoice() (string, error) {
	switch {
	case f.configDir != "" && f.sourceAppConfig != "":
		return "", errors.New("--config-dir and --source-appconfig are both given: name one source of the site file")
	case f.configDir != "":
		return "file", nil
	case f.sourceAppConfig != "":
		if _, _, _, err := appConfigPath(f.sourceAppConfig, len(f.sites) > 0); err != nil {
			return "", err
		}
		return "appconfig", nil
	default:
		return "", errors.New("--config-dir or --source-appconfig is required: the directory of the site file, or its AppConfig APP/ENV/PROFILE")
	}
}

// appConfigPath splits the value of --source-appconfig: APP/ENV/PROFILE, three identifiers (names or ids) none of them empty, or,
// with --site, APP/ENV, whose every document, the site files among them, is the profile of its name (decision 0039, D5).
func appConfigPath(v string, sites bool) (app, env, profile string, err error) {
	parts := strings.Split(v, "/")
	for _, p := range parts {
		if p == "" {
			parts = nil
			break
		}
	}
	switch {
	case sites && len(parts) == 3:
		return "", "", "", fmt.Errorf("--source-appconfig %q is APP/ENV/PROFILE, and with --site every document is the profile of its name: give APP/ENV", v)
	case sites && len(parts) == 2:
		return parts[0], parts[1], "", nil
	case !sites && len(parts) == 3:
		return parts[0], parts[1], parts[2], nil
	case sites:
		return "", "", "", fmt.Errorf("--source-appconfig %q is not APP/ENV", v)
	}
	return "", "", "", fmt.Errorf("--source-appconfig %q is not APP/ENV/PROFILE", v)
}

// newFlagSet is the flag set of a command; a test makes its own, so that a bad flag is an error to read, not an exit.
func newFlagSet(name string) *flag.FlagSet { return flag.NewFlagSet(name, flag.ContinueOnError) }

// refuseArguments refuses anything after the flags: parsing stops at the first such word, so every flag behind it would be
// dropped without a word, as with a value that holds an unquoted blank. The words are not repeated: one may be a secret.
func refuseArguments(command string, fs *flag.FlagSet) error {
	if fs.NArg() != 0 {
		return fmt.Errorf("%s: %d unexpected arguments after the flags (their values are not shown)", command, fs.NArg())
	}
	return nil
}

func serve(args []string) error { return serveContext(context.Background(), args) }

// serveContext is `session serve` until parent ends (or a signal does): the tests stop it by ending parent.
func serveContext(parent context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	var f serveFlags
	commonFlags(fs, &f)
	fs.StringVar(&f.listen, "listen", ":8080", "the address of the sign-in paths")
	fs.StringVar(&f.checkGRPC, "check-grpc", ":9001", "the address of Envoy's gRPC external authorisation; empty turns it off")
	fs.StringVar(&f.checkHTTP, "check-http", "", "the address of Envoy's HTTP external authorisation (path prefix /check); empty turns it off")
	fs.StringVar(&f.checkNginx, "check-nginx", "", "the address of nginx's auth_request check (paths /auth and /error-page); empty turns it off")
	fs.StringVar(&f.admin, "admin", "127.0.0.1:9090", "the address of /metrics and /healthz")
	f.harden.Register(fs)
	_ = fs.Parse(args)
	f.harden.Place = place.Here()
	if err := refuseArguments("serve", fs); err != nil {
		return err
	}
	if err := f.required(); err != nil {
		return err
	}
	if err := f.wrappedRequired(); err != nil {
		return err
	}
	if err := f.checkMemoryStore(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(parent, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// The flags are parsed and checked, and nothing is read yet: the process is hardened now, before the site file, a key or the
	// store is opened (atoom's record 0049). A failed step ends the start. On the no-swap path the watcher of atoom's harden stops
	// the serving context when swap appears, so that the deferred close of the app wipes what it can; the process exits right after.
	report, err := hardenStart("serve", f.harden, func(reason error) {
		slog.Error("swap found while running without a memory lock, stopping", "reason", reason.Error())
		stop()
	})
	if err != nil {
		return err
	}
	f.memoryReadable = len(report.Missing) > 0
	stopTelemetry, err := startTelemetry(ctx, telemetry.ServiceServe, &f)
	if err != nil {
		return err
	}
	defer stopTelemetry()
	// After the telemetry, so that its line is sent too, and before anything is built that takes memory.
	setMemoryLimit()
	if f.memoryStore {
		stopStore, err := startMemoryStore(ctx, &f)
		if err != nil {
			return err
		}
		defer stopStore()
	}
	app, err := buildApp(ctx, f, true)
	if errors.Is(err, errStartStopped) {
		slog.Info("stopped before the start was complete")
		return nil
	}
	if err != nil {
		return err
	}
	defer app.close()
	// The service only reads the generations of the rings and never makes one (decision 0052): a start without an active generation
	// of a ring signs nothing, so it does not start, and says which ring and what to run.
	if err := app.requireGenerations(ctx); err != nil {
		return err
	}
	return app.run(ctx, f)
}

// buildApp is build; a test replaces it to see what runs before the app is built.
var buildApp = build

// authorizer runs the API Gateway Lambda authorizer (decision 0014): a native Go handler of the check for both API Gateway
// products, not behind the Lambda Web Adapter, which cannot answer authorizer events. It has no listener and no sign-in paths;
// the sign-in function is `session serve` behind the adapter. It runs only as a Lambda function.
func authorizer(args []string) error {
	fs := flag.NewFlagSet("authorizer", flag.ExitOnError)
	var f serveFlags
	commonFlags(fs, &f)
	f.harden.Register(fs)
	_ = fs.Parse(args)
	f.harden.Place = place.Here()
	if err := refuseArguments("authorizer", fs); err != nil {
		return err
	}
	if err := f.required(); err != nil {
		return err
	}
	if err := f.wrappedRequired(); err != nil {
		return err
	}
	if err := f.refuseMemoryStore("session authorizer"); err != nil {
		return err
	}
	if os.Getenv("AWS_LAMBDA_RUNTIME_API") == "" {
		return errors.New("session authorizer runs as an AWS Lambda function: AWS_LAMBDA_RUNTIME_API is not set")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	if len(f.sites) > 1 {
		return errors.New("session authorizer serves one site: on API Gateway an installation is one site (decision 0039, D8)")
	}
	// The authorizer signs the identity header, so it opens wrapped pairs: it is hardened like serve (decision 0052), and does not
	// start when a step fails (decision 0066 has the one exception). session has not run in a real Lambda account.
	report, err := hardenStart("authorizer", f.harden, func(reason error) {
		slog.Error("swap found while running without a memory lock, stopping", "reason", reason.Error())
		stop()
	})
	if err != nil {
		return err
	}
	f.memoryReadable = len(report.Missing) > 0
	stopTelemetry, err := startTelemetry(ctx, telemetry.ServiceServe, &f)
	if err != nil {
		return err
	}
	defer stopTelemetry()
	f.opensPairs = true
	app, err := buildApp(ctx, f, false)
	if err != nil {
		return err
	}
	defer app.close()
	for _, s := range app.sites {
		if err := refuseBearerOnAPIGateway(s.core.Rules()); err != nil {
			return err
		}
		if err := refuseEmailHeaderOnAPIGateway(s.core.Rules()); err != nil {
			return err
		}
	}
	app.startRunners(ctx)
	// The table is the authorizer's check: with --site it refuses a request whose host is not the site's, as a deny (D2 and D8).
	// The start may have changed a ring: its record is sent before the environment can be frozen.
	app.finishRecords(ctx)
	startLambda(app.authorizerHandler(), lambda.WithContext(ctx))
	return nil
}

// startLambda runs the function until Lambda ends it. A test replaces it.
var startLambda = lambda.StartWithOptions

// refuseBearerOnAPIGateway refuses a site file with a route that takes a bearer (decision 0040): the HTTP API reserves Authorization,
// the authorizer's identity source is the cookie, so API Gateway never calls the function for a request without one, and the
// authorizer cannot set the WWW-Authenticate header that an MCP client needs. A site that needs bearer callers uses Envoy or nginx.
func refuseBearerOnAPIGateway(r core.Rules) error {
	if r.HasBearerRoutes() {
		return errors.New("session authorizer: the site file has a route with callers bearer or both, which API Gateway cannot serve " +
			"(decision 0040): run the site behind Envoy or nginx")
	}
	return nil
}

// refuseEmailHeaderOnAPIGateway refuses a site file with email_header (decision 0057): an API Gateway authorizer can neither set a
// header for the integration nor remove a caller's own.
func refuseEmailHeaderOnAPIGateway(r core.Rules) error {
	if r.EmailHeader != "" {
		return errors.New("session authorizer: the site file has email_header, which API Gateway cannot serve: " +
			"run the site behind Envoy or nginx")
	}
	return nil
}

// newDynamoDB is the DynamoDB client of the store driver, at an endpoint other than AWS's when one is given (DynamoDB Local).
func newDynamoDB(cfg aws.Config, endpoint string) *awsdynamodb.Client {
	return awsdynamodb.NewFromConfig(cfg, func(o *awsdynamodb.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
		}
	})
}

// openSource mounts the driver of the source port, which serves the site file and the policy document (decision 0032): atoom's Go
// source/file over --config-dir, or atoom's Go source/appconfig over --source-appconfig, exactly one of them. On Lambda the
// directory is the configuration layer (decision 0012) until a site moves to AppConfig (decision 0030). The core, the policy loader
// and the authorizer read only the port's client, so the driver is mounted here and nothing else changes. The AppConfig client
// takes the region, the credentials and an endpoint of another place (AWS_ENDPOINT_URL_APPCONFIGDATA) from cfg.
func openSource(f serveFlags, cfg aws.Config) (*atoomx.Source, error) {
	kind, err := f.sourceChoice()
	if err != nil {
		return nil, err
	}
	if kind == "appconfig" {
		app, env, profile, _ := appConfigPath(f.sourceAppConfig, len(f.sites) > 0)
		src, err := atoomx.AppConfigSource(appconfigdata.NewFromConfig(cfg), app, env, profile)
		if err != nil {
			return nil, fmt.Errorf("source appconfig: %w", err)
		}
		slog.Info("source", "driver", "appconfig", "application", app, "environment", env, "profile", profile)
		return src, nil
	}
	src, err := atoomx.FileSource(f.configDir)
	if err != nil {
		return nil, fmt.Errorf("config dir: %w", err)
	}
	return src, nil
}

// auditScope is the scope of the audit log: the label --audit-scope, or local when it is unset. It is a name only (decision 0027).
func auditScope(label string) string {
	if label == "" {
		return "local"
	}
	return label
}

// auditScopeChoice refuses a --audit-scope that audit's emitter would refuse, when the flags are read: before a key, the store or
// the transport is touched.
func (f serveFlags) auditScopeChoice() error {
	if !audit.ValidScope(auditScope(f.auditScope)) {
		return fmt.Errorf("--audit-scope %q: 1 to 64 letters, digits, '.', '_' or '-', starting with a letter or digit "+
			"(for example production); leave it unset for local", f.auditScope)
	}
	return nil
}

// choice is the audit transport the flags select (decisions 0024 and 0032): exactly one of --audit-socket, --audit-nats,
// --audit-sqs and --audit-stdout, whatever --audit-scope says. The settings of NATS need --audit-nats.
func (a auditFlags) choice() (string, error) {
	var given []string
	for _, s := range []struct {
		name string
		set  bool
	}{{"--audit-socket", a.socket != ""}, {"--audit-nats", a.nats.URL != ""}, {"--audit-sqs", a.sqs != ""}, {"--audit-stdout", a.stdout}} {
		if s.set {
			given = append(given, s.name)
		}
	}
	switch len(given) {
	case 0, 1:
	case 2:
		return "", fmt.Errorf("%s and %s are both given: name one place for the security-audit records", given[0], given[1])
	default:
		return "", fmt.Errorf("%s are all given: name one place for the security-audit records", strings.Join(given, ", "))
	}
	if a.nats.URL == "" {
		for _, s := range []struct{ name, v string }{{"--audit-nats-stream", a.nats.Stream}, {"--audit-nats-subject", a.nats.Subject},
			{"--audit-nats-creds", a.nats.Creds}, {"--audit-nats-token-file", a.nats.TokenFile}, {"--audit-nats-tls-ca", a.nats.TLSCA}} {
			if s.v != "" {
				return "", fmt.Errorf("%s is given without --audit-nats", s.name)
			}
		}
	}
	if len(given) == 0 {
		return "", errors.New("an audit transport is required: --audit-socket (the emit socket of the transport driver whose consumer is the audit writer), " +
			"--audit-nats or --audit-sqs (a transport driver in this process); --audit-stdout writes the records to stdout instead, for local development")
	}
	switch given[0] {
	case "--audit-nats":
		switch {
		case a.nats.Stream == "" || a.nats.Subject == "":
			return "", errors.New("--audit-nats needs --audit-nats-stream and --audit-nats-subject")
		case a.nats.Creds != "" && a.nats.TokenFile != "":
			return "", errors.New("--audit-nats-creds and --audit-nats-token-file are both given: name one credential")
		}
		return "nats", nil
	case "--audit-sqs":
		return "sqs", nil
	case "--audit-socket":
		return "socket", nil
	default:
		return "stdout", nil
	}
}

// auditTransport is the client of the transport port (decisions 0024 and 0032), and the function that stops it: the emit socket of
// a transport driver (--audit-socket); atoom's Go transport/nats (--audit-nats) or transport/sqs (--audit-sqs, the switch of a
// Lambda function, which has no spool sidecar), mounted in this process; or, with --audit-stdout for local development, the driver
// Lines in this process, which writes each record as one JSON line to w. Exactly one of them. The connection and credentials of
// NATS, and the SQS client's region and credentials (from cfg), are the host's: atoom's drivers know no deployment. scope is the
// scope of the log that the sites' Auditors write (auditScope): the drivers in this process name the emitter from it (decision 0081).
func auditTransport(a auditFlags, scope string, cfg aws.Config, w io.Writer) (transportv1alpha1connect.TransportServiceClient, func(), error) {
	kind, err := a.choice()
	if err != nil {
		return nil, nil, err
	}
	switch kind {
	case "socket":
		return audit.Socket(a.socket), func() {}, nil
	case "nats":
		o := a.nats
		o.Scope = scope
		return audit.NATS(o)
	case "sqs":
		return audit.SQS(awssqs.NewFromConfig(cfg), a.sqs, scope)
	default:
		client, stop := audit.NewLines(w).Mount()
		return client, stop, nil
	}
}

// quietRefusals drops the store driver's warning for a refused condition (code aborted): a lost race on an idle refresh or a
// lock is normal, and would otherwise be a log line each (fit spike, section 2.3.2).
type quietRefusals struct{ slog.Handler }

func (q quietRefusals) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == "refused" {
		aborted := false
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "code" && strings.EqualFold(a.Value.String(), "aborted") {
				aborted = true
				return false
			}
			return true
		})
		if aborted {
			return nil
		}
	}
	return q.Handler.Handle(ctx, r)
}

func (q quietRefusals) WithAttrs(as []slog.Attr) slog.Handler {
	return quietRefusals{q.Handler.WithAttrs(as)}
}
func (q quietRefusals) WithGroup(n string) slog.Handler { return quietRefusals{q.Handler.WithGroup(n)} }
