// Command session is the session service: the sign-in paths and the check, for Envoy over gRPC (--check-grpc) and HTTP
// (--check-http) and for nginx's auth_request (--check-nginx), with the exchange client and the identity header for the route modes exchange and identity-header.
// One installation serves one site, or several as its tenants (decision 0039): --site NAME, repeatable, names them, and a request
// finds its site by the host the proxy routed on. Without --site the installation is the one site of the document site.
// On AWS Lambda, the sign-in function is `session serve` behind the Lambda Web Adapter (decision 0012), and the API Gateway
// authorizer is `session authorizer`, a native Go handler of the same check (decision 0014).
//
//	session serve --config-dir DIR|--source-appconfig APP/ENV[/PROFILE] --dynamodb-table NAME|--store-socket PATH [--site NAME ... --installation NAME]
//	              [--key-dir DIR] [--key-socket PATH] [--key [SITE/]SLOT=DRIVER[:KEY] ...] [--signing-slot [SITE/]PURPOSE=a|b ...]
//	              --audit-socket PATH|--audit-nats URL ...|--audit-sqs QUEUE_URL|--audit-stdout [flags]
//	session authorizer --config-dir DIR|--source-appconfig APP/ENV[/PROFILE] --dynamodb-table NAME [...]   the API Gateway Lambda authorizer (a Lambda function only)
//	session ring show [--ring-site NAME] [serve flags]           the signing keys' rings (decisions 0038 and 0039)
//	session ring revoke --purpose PURPOSE --kid KID [--ring-site NAME] [serve flags]  revoke one signing key, at once and for good
//	session site erase --erase-site NAME [--confirm NAME] [serve flags]  offboard a site: a dry run, or with --confirm erase its seal scope and its store items (decision 0039, D9)
//	session check --site FILE [--site FILE ...] [--site-publisher [SITE/]KID=FILE ...]  validate site files, and that no host or name is used twice
//	session purposes [--installation NAME] --site NAME ... [--site-file FILE ...] [--slot PURPOSE=HH ...]    the key purposes a key driver over a socket declares (decision 0044)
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

	"github.com/truvity/atoom/transport/gen/atoom/transport/v1alpha1/transportv1alpha1connect"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/apigateway"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/site"
)

// version is session's release, a semantic version: the audit records name it (metadata.product.version).
var version = "0.0.0-dev"

func main() {
	slog.SetDefault(slog.New(quietRefusals{slog.NewJSONHandler(os.Stderr, nil)}))
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "authorizer":
		err = authorizer(os.Args[2:])
	case "ring":
		err = ring(os.Args[2:], os.Stdout)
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
	fmt.Fprintln(os.Stderr, "usage: session serve|authorizer|ring|site|check|catalogue|purposes|from-securitypolicy|version (session <command> -h for its flags)")
	os.Exit(2)
}

// check validates site files (decision 0039, D5): each file on its own, and then together, so that a host or a site name used
// twice is found before a start refuses both sites.
func check(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	var paths listFlag
	var publishers listFlag
	fs.Var(&paths, "site", "a site file to validate; repeatable: the files of one installation are checked together")
	fs.Var(&publishers, "site-publisher", "[SITE/]KID=FILE, repeatable: as for session serve, the publisher whose signature a site file must carry; "+
		"given, every file must be a signed document of the kind "+site.Kind+" that verifies, and what is validated is its payload")
	_ = fs.Parse(args)
	if len(paths) == 0 {
		return errors.New("check: --site FILE is required")
	}
	// The files name their sites, which the keys of SITE/KID=FILE are pinned for: read them once to learn the names.
	var texts [][]byte
	var names []string
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // G304: the file the operator names
		if err != nil {
			return err
		}
		texts = append(texts, b)
		names = append(names, site.NameOf(b))
	}
	pubs, err := readPublishers(publishers, names)
	if err != nil {
		return err
	}
	var files []*site.File
	for i, p := range paths {
		doc, err := site.Open(texts[i], names[i], pubs)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		f, err := site.Parse(doc.Text)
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
// one release, which the deployment signs as the kind AuditCatalogue and gives the writer of its environment.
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
	sites                            listFlag
	sitePublishers                   listFlag
	installation                     string
	siteMaxInflight                  int
	configDir, sourceAppConfig       string
	keyDir, auditScope               string
	table, endpoint                  string
	storeSocket, keySocket           string
	listen, admin                    string
	checkGRPC, checkHTTP, checkNginx string
	storeTimeout, exchangeTimeout    time.Duration
	keys, signingSlots               listFlag
	kmsAliasPrefix, kmsEndpoint      string
	audit                            auditFlags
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
	fs.Var(&f.sitePublishers, "site-publisher", "[SITE/]KID=FILE, repeatable (decision 0039, T3 B): pin the publisher whose signature the site files must carry. FILE is a P-384 "+
		"public key in PEM, KID the kid its signatures name. Once any is given, every site file must be a signed document of the kind SessionSite, "+
		"verified under the keys pinned for its site (SITE/, else the keys without SITE/); an unsigned or wrongly signed file leaves that site unserved. "+
		"Without the flag a site file is the YAML, as before")
	fs.StringVar(&f.installation, "installation", "", "the installation's name: the seal block's installation is session/NAME, the wrapping key's purpose is wrapping-NAME and its "+
		"alias alias/<kms-alias-prefix>/NAME/wrapping. Required with two or more sites; with one it is the site's name")
	fs.IntVar(&f.siteMaxInflight, "site-max-inflight", 0, "the most checks in flight for one site; a site over it answers 503 for its own requests only. "+
		"0 is no cap")
	fs.StringVar(&f.configDir, "config-dir", "", "the directory of the source port's file driver: site.jws (the site file, YAML) or, with --site, "+
		"site-NAME.jws, and the policy bundle; refused with --source-appconfig")
	fs.StringVar(&f.sourceAppConfig, "source-appconfig", "", "APP/ENV/PROFILE: read the documents through atoom's AWS AppConfig driver in this process, "+
		"from the application APP and its environment ENV; the site file is the configuration profile PROFILE, every other document the profile of its name; "+
		"with --site it is APP/ENV, and the site file of NAME is the profile site-NAME; refused with --config-dir")
	fs.StringVar(&f.keyDir, "key-dir", "", "the state directory of the software key driver (mode 0700); required when a key purpose is on it")
	fs.Var(&f.keys, "key", "the key driver of a key slot (client-assertion-a, client-assertion-b, identity-header-a, identity-header-b, "+
		"wrapping): [SITE/]SLOT=software, [SITE/]SLOT=awskms (the KMS key under the alias alias/<kms-alias-prefix>/<site>/SLOT, the wrapping "+
		"key's alias/<kms-alias-prefix>/<installation>/wrapping) or [SITE/]SLOT=awskms:KEY (a KMS key ID, key ARN or alias name); "+
		"repeatable; one not named is on software. Without SITE/ a value is for that slot of every site, and a :KEY needs SITE/ when "+
		"there are several sites, because a key is one site's; wrapping takes no site. The signing purposes have two slots each (decision 0038). "+
		"An interim for a deployment with one key for each purpose (decision 0050): [SITE/]client-assertion-b=none or [SITE/]identity-header-b=none "+
		"leaves the spare slot unbound, so the ring has one slot and no rotation; only a -b slot may be none, never wrapping")
	fs.Var(&f.signingSlots, "signing-slot", "the current slot of a signing purpose's ring, whose key is to sign: [SITE/]PURPOSE=a or [SITE/]PURPOSE=b "+
		"(client-assertion, identity-header); repeatable; a purpose not named is on a; without SITE/ it is the purpose's slot at every site")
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
	fs.StringVar(&f.auditScope, "audit-scope", "", "the scope of the security-audit log, a label of the installation (unset is local); "+
		"nothing in session decides by its value")
	fs.StringVar(&f.table, "dynamodb-table", "", "the DynamoDB table of the store driver; exactly one of --dynamodb-table and --store-socket")
	fs.StringVar(&f.storeSocket, "store-socket", "", "the UNIX socket of a store driver that runs as a process of its own (atoom's store-rqlite serve --socket), "+
		"in place of the DynamoDB driver in this process; exactly one of --dynamodb-table and --store-socket (decision 0044)")
	fs.StringVar(&f.keySocket, "key-socket", "", "the UNIX socket of a key driver that runs as a process of its own (atoom's key/software or key/yubikeypiv thin main): "+
		"every key slot that --key does not name is on it, and --key SLOT=socket names one; the driver must declare the purposes of `session purposes`; "+
		"session is one more client of it and holds no key (decision 0044)")
	fs.StringVar(&f.endpoint, "dynamodb-endpoint", "", "a DynamoDB endpoint other than AWS's (DynamoDB Local)")
	fs.DurationVar(&f.storeTimeout, "store-timeout", core.DefaultStoreTimeout, "the timeout of every store call; shorter than the proxy's timeout for the check")
	fs.DurationVar(&f.exchangeTimeout, "exchange-timeout", core.DefaultExchangeTimeout,
		"the bound of a check's token exchange (lock, refresh, issuer call); store timeout plus this is shorter than the proxy's timeout for the check")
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
	return nil
}

// storeChoice is the store driver the flags select: exactly one of --dynamodb-table (atoom's store/dynamodb in this process) and
// --store-socket (a store driver over a UNIX socket, decision 0044). The DynamoDB endpoint belongs to the table.
func (f serveFlags) storeChoice() error {
	switch {
	case f.table != "" && f.storeSocket != "":
		return errors.New("--dynamodb-table and --store-socket are both given: name one store driver")
	case f.table == "" && f.storeSocket == "":
		return errors.New("--dynamodb-table or --store-socket is required: the store driver in this process, or the socket of one")
	case f.storeSocket != "" && f.endpoint != "":
		return errors.New("--dynamodb-endpoint is given with --store-socket: it belongs to --dynamodb-table")
	}
	return nil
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

// publishers reads the keys of --site-publisher. names are the sites the installation serves; none is an installation without --site,
// which takes the key without SITE/ only.
func (f serveFlags) publishers(names []string) (*site.Publishers, error) {
	return readPublishers(f.sitePublishers, names)
}

// readPublishers pins the keys of the values of --site-publisher; names nil takes the key without SITE/ only.
func readPublishers(values []string, names []string) (*site.Publishers, error) {
	var pins []site.Pin
	for _, v := range values {
		pin, err := site.ParsePin(v, func(path string) ([]byte, error) { return os.ReadFile(path) }) //nolint:gosec // G304: the file the operator names
		if err != nil {
			return nil, err
		}
		pins = append(pins, pin)
	}
	if len(names) == 0 {
		names = nil
	}
	return site.NewPublishers(pins, names)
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

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	var f serveFlags
	commonFlags(fs, &f)
	fs.StringVar(&f.listen, "listen", ":8080", "the address of the sign-in paths")
	fs.StringVar(&f.checkGRPC, "check-grpc", ":9001", "the address of Envoy's gRPC external authorisation; empty turns it off")
	fs.StringVar(&f.checkHTTP, "check-http", "", "the address of Envoy's HTTP external authorisation (path prefix /check); empty turns it off")
	fs.StringVar(&f.checkNginx, "check-nginx", "", "the address of nginx's auth_request check (paths /auth and /error-page); empty turns it off")
	fs.StringVar(&f.admin, "admin", "127.0.0.1:9090", "the address of /metrics and /healthz")
	_ = fs.Parse(args)
	if err := f.required(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	app, err := build(ctx, f, true)
	if err != nil {
		return err
	}
	defer app.close()
	return app.run(ctx, f)
}

// authorizer runs the API Gateway Lambda authorizer (decision 0014): a native Go handler of the check for both API Gateway
// products, not behind the Lambda Web Adapter, which cannot answer authorizer events. It has no listener and no sign-in paths;
// the sign-in function is `session serve` behind the adapter. It runs only as a Lambda function.
func authorizer(args []string) error {
	fs := flag.NewFlagSet("authorizer", flag.ExitOnError)
	var f serveFlags
	commonFlags(fs, &f)
	_ = fs.Parse(args)
	if err := f.required(); err != nil {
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
	app, err := build(ctx, f, false)
	if err != nil {
		return err
	}
	defer app.close()
	for _, s := range app.sites {
		if err := refuseBearerOnAPIGateway(s.core.Rules()); err != nil {
			return err
		}
	}
	app.startRunners(ctx)
	// The table is the authorizer's check: with --site it refuses a request whose host is not the site's, as a deny (D2 and D8).
	lambda.StartWithOptions((&apigateway.Authorizer{Core: app.table}).Handle, lambda.WithContext(ctx))
	return nil
}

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

// newDynamoDB is the DynamoDB client of the store driver, at an endpoint other than AWS's when one is given (DynamoDB Local).
func newDynamoDB(cfg aws.Config, endpoint string) *awsdynamodb.Client {
	return awsdynamodb.NewFromConfig(cfg, func(o *awsdynamodb.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
		}
	})
}

// openSource mounts the driver of the source port, which serves the site file and the policy bundle (decision 0032): atoom's Go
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
// NATS, and the SQS client's region and credentials (from cfg), are the host's: atoom's drivers know no deployment.
func auditTransport(a auditFlags, cfg aws.Config, w io.Writer) (transportv1alpha1connect.TransportServiceClient, func(), error) {
	kind, err := a.choice()
	if err != nil {
		return nil, nil, err
	}
	switch kind {
	case "socket":
		return audit.Socket(a.socket), func() {}, nil
	case "nats":
		return audit.NATS(a.nats)
	case "sqs":
		return audit.SQS(awssqs.NewFromConfig(cfg), a.sqs)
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
