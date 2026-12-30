package atoomx

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"atoom.id/common/call"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/key/purpose"
	"atoom.id/key/software"
	"atoom.id/source/appconfig"
	"atoom.id/source/file"
	"atoom.id/source/gen/atoom/source/v1alpha1/sourcev1alpha1connect"
	storedyn "atoom.id/store/dynamodb"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

// Store is a mounted store driver and its client.
type Store struct {
	Items storev1alpha1connect.ItemServiceClient
	Stop  func()
}

// DynamoDB mounts atoom's store/dynamodb driver over the given DynamoDB client and table.
func DynamoDB(api storedyn.API, table string) (*Store, error) {
	svc, err := storedyn.New(storedyn.Options{DynamoDB: api, Table: table})
	if err != nil {
		return nil, err
	}
	path, h := svc.Handler()
	hc, stop := Mount(path, h)
	return &Store{Items: storev1alpha1connect.NewItemServiceClient(hc, "http://store", call.ClientOptions()...), Stop: stop}, nil
}

// Keys is a mounted key driver and its client.
type Keys struct {
	Keys keyv1alpha1connect.KeyStoreServiceClient
	Stop func()
}

// SoftwareKeys mounts atoom's key/software driver over a state directory, with the purposes session declares. The driver knows
// nothing of the installation it runs in (atoom 0.7.0): a deployment that must not hold keys in files puts its purposes on AWS KMS
// (--key PURPOSE=awskms), and then this driver is not mounted.
func SoftwareKeys(stateDir string, purposes []purpose.Declaration) (*Keys, error) {
	return softwareKeys(stateDir, purposes, false)
}

// The names of the files in the state directory of key/software, which does not export them: a root key set, a key, and the start of
// the name of a file that is being written. Tests hold the first two: a start on an existing root must not add a version, and must
// take the wrapping key that an earlier start made.
const (
	labRootExt = ".root"
	keyFileExt = ".p8"
	tempMark   = ".tmp-"
)

// makeLabRoot makes the root key set of the lab root's purpose in a state directory that is the local run's own: absent, empty, or
// holding nothing but the root key sets of the declared roots and, once this root is there, the keys of the declared purposes.
// Anything else is refused and nothing is written, because a root written into the directory of a real installation's keys would
// make its next start refuse the directory. An existing root is left as it is, and the driver checks it when it opens. No error
// names a path.
func makeLabRoot(stateDir string, purposes []purpose.Declaration, name string) error {
	own, roots := map[string]bool{}, map[string]bool{}
	for _, d := range purposes {
		if d.Algorithm != purpose.ROOT {
			own[d.Name+keyFileExt] = true
		} else {
			roots[d.Name+labRootExt] = true
		}
	}
	entries, err := os.ReadDir(stateDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return fmt.Errorf("lab root: --key-dir cannot be read: %w", err)
	}
	have, others, foreign := false, false, false
	for _, e := range entries {
		switch n := e.Name(); {
		case strings.HasPrefix(n, tempMark):
		case n == name+labRootExt:
			have = true
		case roots[n]: // the other lab root of this run
		case own[n]:
			others = true
		default:
			foreign = true
		}
	}
	switch {
	case foreign || (others && !have):
		return errors.New("lab root: --key-dir holds keys or files that are not this local run's, so nothing was written to it: " +
			"give the run with --root-key lab a directory of its own")
	case have:
		return nil
	}
	if _, err := software.AddRootVersion(stateDir, purposes, name); err != nil {
		return fmt.Errorf("lab root: %w", err)
	}
	return nil
}

func softwareKeys(stateDir string, purposes []purpose.Declaration, labRoot bool) (*Keys, error) {
	svc, err := software.New(software.Options{StateDir: stateDir, Purposes: purposes, LabRoot: labRoot})
	if err != nil {
		return nil, err
	}
	path, h := svc.Handler()
	hc, stop := Mount(path, h)
	return &Keys{Keys: keyv1alpha1connect.NewKeyStoreServiceClient(hc, "http://key", call.ClientOptions()...), Stop: stop}, nil
}

// Source is a mounted source driver and its client.
type Source struct {
	Source sourcev1alpha1connect.SourceServiceClient
	Stop   func()
}

// FileSource mounts atoom's Go source/file driver over a directory of documents (<name>.jws).
func FileSource(dir string) (*Source, error) {
	d, err := file.Open(dir)
	if err != nil {
		return nil, err
	}
	svc, err := file.New(file.Options{Dir: d})
	if err != nil {
		_ = d.Close()
		return nil, err
	}
	path, h := svc.Handler()
	hc, stop := Mount(path, h)
	return &Source{Source: sourcev1alpha1connect.NewSourceServiceClient(hc, "http://source", call.ClientOptions()...),
		Stop: func() { stop(); _ = d.Close() }}, nil
}

// SiteDocument is the name of the site file in the source port: site.jws for the file driver, the configuration profile that
// --source-appconfig names for the AppConfig driver.
const SiteDocument = "site"

// AppConfigSource mounts atoom's Go source/appconfig driver over the AppConfig data client, for one application and environment
// (decision 0032). The site file is the configuration profile siteProfile; every other document the site file names (the policy
// bundle, the error page) is the profile of its own name. With no siteProfile (an installation with --site, decision 0039) every
// document is the profile of its name, the site files site-NAME among them. The driver calls nothing until the first read, and polls AppConfig at
// most once in each interval AppConfig answers.
func AppConfigSource(api appconfig.API, application, environment, siteProfile string) (*Source, error) {
	var profiles map[string]string
	if siteProfile != "" {
		profiles = map[string]string{SiteDocument: siteProfile}
	}
	svc, err := appconfig.New(appconfig.Options{AppConfig: api, Application: application, Environment: environment, Profiles: profiles})
	if err != nil {
		return nil, err
	}
	path, h := svc.Handler()
	hc, stop := Mount(path, h)
	return &Source{Source: sourcev1alpha1connect.NewSourceServiceClient(hc, "http://source", call.ClientOptions()...), Stop: stop}, nil
}
