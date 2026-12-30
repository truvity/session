package atoomx

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"atoom.id/common/call"
	"atoom.id/key/awskms"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/key/purpose"
	"atoom.id/key/route"
)

// The key drivers session can run for a purpose (design section 9, decision 0019). Which one holds each purpose is a start-up
// setting, not part of the site file.
const (
	// DriverSoftware is atoom's key/software: a key file in a state directory. For local runs and tests, and for installs that
	// accept a key on disk.
	DriverSoftware = "software"
	// DriverAWSKMS is atoom's key/awskms: a key that lives in AWS KMS and never leaves it.
	DriverAWSKMS = "awskms"
	// DriverSocket is a key driver that runs as a process of its own and is reached over a UNIX socket (--key-socket): atoom's
	// key/software or key/yubikeypiv thin main. session is one more client of it, and holds no key itself (decision 0044).
	DriverSocket = "socket"
	// DriverLab is the root on atoom's lab root (record 0049): a root key set file in the state directory, served by the software
	// driver with its LabRoot option. For a developer's local run only (decision 0065). It holds the root and no other key, so it is
	// a choice of --root-key and never of --key.
	DriverLab = "lab"
)

// KeySlot is one key of the installation as --key names it: the key port's purpose that is declared to a driver, and the slot name
// and site that --key gives it (decision 0039, D5). The signing keys are slots of a site, <purpose>-<letter> (the key port's
// purpose is <purpose>-<site>-<letter>); the wrapping key is the installation's, with no site.
type KeySlot struct {
	// Declaration is the purpose as the key port knows it.
	Declaration purpose.Declaration
	// Site is the site the key is of; empty for the wrapping key.
	Site string
	// Slot is the name --key uses: client-assertion-a, identity-header-b, wrapping.
	Slot string
	// SameAs, when set, is the purpose whose driver and key this one takes: the data root takes the root's. --key cannot name such
	// a slot, and Slot is then the other purpose's, so that both have one alias on AWS KMS.
	SameAs string
}

// ChoiceName is the purpose under which the choices hold the driver and key of this slot.
func (k KeySlot) ChoiceName() string {
	if k.SameAs != "" {
		return k.SameAs
	}
	return k.Declaration.Name
}

// KeyChoice is the driver of one purpose and, on AWS KMS, the key the deployment names for it.
type KeyChoice struct {
	Driver string
	// Key is the KMS key of the purpose: a key ID, a key ARN or an alias name (alias/...). Empty finds the key by its alias,
	// alias/<prefix>/<site>/<slot> (the wrapping key's is alias/<prefix>/<installation>/wrapping). Always empty for the software
	// driver.
	Key string
}

// ParseKeyChoices reads the values of --key, each [SITE/]SLOT=DRIVER or [SITE/]SLOT=awskms:KEY, against the slots of the
// installation. Without SITE/ the driver is the one of that slot at every site, and the key of an installation of one site; a
// key needs SITE/ where there are several, because a key is one site's. A slot with SITE/ wins over the same slot without it.
// The result is by the key port's purpose. A purpose that no value names is on the software driver. A slot named twice, a slot or
// a site that is not there, a site on the wrapping key, a driver session does not know and a key for the software driver are
// refused.
func ParseKeyChoices(values []string, slots []KeySlot) (map[string]KeyChoice, error) {
	return ParseKeyChoicesOn(values, slots, DriverSoftware)
}

// ParseKeyChoicesOn is ParseKeyChoices for an installation whose default driver is def, the driver of a purpose that no value
// names: software, or socket when --key-socket is given. The driver socket takes no key and needs the socket (KeyOptions.Socket).
func ParseKeyChoicesOn(values []string, slots []KeySlot, def string) (map[string]KeyChoice, error) {
	out := make(map[string]KeyChoice, len(slots))
	// A slot that takes another purpose's choice has none of its own.
	slots = slices.DeleteFunc(slices.Clone(slots), func(k KeySlot) bool { return k.SameAs != "" })
	for _, k := range slots {
		out[k.Declaration.Name] = KeyChoice{Driver: def}
	}
	sites := map[string]bool{}
	for _, k := range slots {
		if k.Site != "" {
			sites[k.Site] = true
		}
	}
	seen := map[string]bool{}
	type setting struct {
		name string
		c    KeyChoice
		of   []KeySlot
	}
	var general, specific []setting
	for _, v := range values {
		name, spec, ok := strings.Cut(v, "=")
		if !ok || name == "" || spec == "" {
			return nil, fmt.Errorf("--key %q: want [SITE/]SLOT=DRIVER or [SITE/]SLOT=awskms:KEY", v)
		}
		if seen[name] {
			return nil, fmt.Errorf("--key %q: the slot %q is named twice", v, name)
		}
		seen[name] = true
		site, slot := "", name
		if i := strings.IndexByte(name, '/'); i >= 0 {
			site, slot = name[:i], name[i+1:]
		}
		var of []KeySlot
		for _, k := range slots {
			if k.Slot == slot && (site == "" || k.Site == site) {
				of = append(of, k)
			}
		}
		switch {
		case site != "" && !sites[site]:
			return nil, fmt.Errorf("--key %q: %q is not a site this installation serves", v, site)
		case site != "" && slot == slotWrapping:
			return nil, fmt.Errorf("--key %q: the wrapping key is the installation's and takes no site", v)
		case len(of) == 0:
			return nil, fmt.Errorf("--key %q: session has no key slot %q (it has %s)", v, slot, strings.Join(slotNames(slots), ", "))
		}
		driver, key, _ := strings.Cut(spec, ":")
		switch driver {
		case DriverSoftware:
			if key != "" {
				return nil, fmt.Errorf("--key %q: the software driver takes no key (its keys are in --key-dir)", v)
			}
		case DriverSocket:
			if key != "" {
				return nil, fmt.Errorf("--key %q: the socket driver takes no key (it holds the keys of the purposes it declares)", v)
			}
		case DriverAWSKMS:
			if strings.Contains(spec, ":") && key == "" {
				return nil, fmt.Errorf("--key %q: an empty KMS key", v)
			}
			if key != "" && site == "" && len(of) > 1 {
				return nil, fmt.Errorf("--key %q: a key is one site's: name the site, SITE/%s=awskms:KEY", v, slot)
			}
		default:
			return nil, fmt.Errorf("--key %q: unknown key driver %q (software, awskms or socket)", v, driver)
		}
		s := setting{name: name, c: KeyChoice{Driver: driver, Key: key}, of: of}
		if site == "" {
			general = append(general, s)
		} else {
			specific = append(specific, s)
		}
	}
	for _, s := range append(general, specific...) {
		for _, k := range s.of {
			out[k.Declaration.Name] = s.c
		}
	}
	return out, nil
}

// slotWrapping is the --key name of the wrapping key: the purpose's name in the key port.
const slotWrapping = "wrapping"

func slotNames(slots []KeySlot) []string {
	var out []string
	for _, k := range slots {
		if !slices.Contains(out, k.Slot) {
			out = append(out, k.Slot)
		}
	}
	return out
}

func names(declared []purpose.Declaration) []string {
	out := make([]string, 0, len(declared))
	for _, d := range declared {
		out = append(out, d.Name)
	}
	return out
}

// KeyOptions are what OpenKeys needs.
type KeyOptions struct {
	// Slots are the keys session declares; Choices says which driver holds each (ParseKeyChoices).
	Slots   []KeySlot
	Choices map[string]KeyChoice
	// StateDir is the software driver's, when a purpose is on it.
	StateDir string
	// Socket is the UNIX socket of the key driver that holds the purposes on the driver socket (--key-socket). OpenKeys dials
	// nothing; the seal block's first call at start is the first.
	Socket string
	// KMS returns the KMS client, when a purpose is on AWS KMS. It is called once, and only then, so an install without AWS needs
	// no AWS configuration.
	KMS func() (awskms.API, error)
	// AliasPrefix is the prefix of the aliases of the keys on AWS KMS that name no key: alias/<AliasPrefix>/<site>/<slot> for a
	// site's key and alias/<AliasPrefix>/<Installation>/wrapping for the wrapping key (decision 0039, D5 and D6). With the
	// default prefix, session, a site's alias is the same as before the sites were tenants of an installation.
	AliasPrefix string
	// Installation is the installation's name, for the wrapping key's alias.
	Installation string
	// MakeLabRoot makes the root key set of a purpose on the driver lab when the state directory has none. Only the local run of
	// `session serve` sets it (decision 0065).
	MakeLabRoot bool
}

// Alias is the alias name of a key on AWS KMS that the deployment names no key for.
func (o KeyOptions) alias(k KeySlot) string {
	if k.Site == "" {
		return "alias/" + o.AliasPrefix + "/" + o.Installation + "/" + k.Slot
	}
	return "alias/" + o.AliasPrefix + "/" + k.Site + "/" + k.Slot
}

// KeySet is the mounted key drivers and the client of each purpose's driver.
type KeySet struct {
	clients map[string]keyv1alpha1connect.KeyStoreServiceClient
	drivers map[string]string
	stops   []func()
}

// For returns the client of the driver that holds the purpose.
func (k *KeySet) For(name string) keyv1alpha1connect.KeyStoreServiceClient { return k.clients[name] }

// Route is one client of the key port in front of the mounted drivers (atoom's key/route): each call goes to the driver that
// holds its purpose, so the seal block takes one client whatever driver each purpose is on.
func (k *KeySet) Route() (*route.Client, error) { return route.New(k.clients) }

// Driver names the driver that holds the purpose.
func (k *KeySet) Driver(name string) string { return k.drivers[name] }

// Stop stops the mounted drivers.
func (k *KeySet) Stop() {
	for _, s := range slices.Backward(k.stops) {
		s()
	}
}

// OpenKeys mounts one driver of each kind that holds a purpose, each declared only the purposes it holds, so a driver refuses
// the others. Every key on AWS KMS is the named key or its alias, never found by a prefix, so that a site's alias does not depend on
// the installation's name. The KMS driver never makes a key (CreateKeys off): the deployment makes the keys and holds their key policy, and the
// role of session needs kms:DescribeKey and kms:GetPublicKey, kms:Sign for a signing purpose and kms:DeriveSharedSecret for the
// seal block's wrapping key (ECC_NIST_P384, KEY_AGREEMENT). Nothing is called here; the seal block (sealer.Open) ensures the
// key of each purpose at start.
func OpenKeys(o KeyOptions) (*KeySet, error) {
	ks := &KeySet{clients: map[string]keyv1alpha1connect.KeyStoreServiceClient{}, drivers: map[string]string{}}
	ok := false
	defer func() {
		if !ok {
			ks.Stop()
		}
	}()
	byDriver := map[string][]purpose.Declaration{}
	kmsKeys := map[string]string{}
	for _, k := range o.Slots {
		d := k.Declaration
		c, has := o.Choices[k.ChoiceName()]
		if !has {
			if k.SameAs != "" {
				return nil, fmt.Errorf("atoomx: %s takes the driver of %s, and none is chosen for it", d.Name, k.SameAs)
			}
			c = KeyChoice{Driver: DriverSoftware}
		}
		switch c.Driver {
		case DriverSoftware, DriverAWSKMS, DriverSocket:
		case DriverLab:
			if d.Algorithm != purpose.ROOT {
				return nil, fmt.Errorf("atoomx: the lab root holds a root only, not %s", d.Name)
			}
		default:
			return nil, fmt.Errorf("atoomx: unknown key driver %q", c.Driver)
		}
		byDriver[c.Driver] = append(byDriver[c.Driver], d)
		ks.drivers[d.Name] = c.Driver
		if c.Driver == DriverAWSKMS {
			kmsKeys[d.Name] = c.Key
			if c.Key == "" {
				kmsKeys[d.Name] = o.alias(k)
			}
		}
	}
	// The lab root and the software keys share one driver: it refuses a file of a purpose it was not declared, and both are in the
	// state directory.
	lab := byDriver[DriverLab]
	if ds := slices.Concat(byDriver[DriverSoftware], lab); len(ds) > 0 {
		if o.StateDir == "" {
			return nil, fmt.Errorf("--key-dir is required: the purposes %s are on the software key driver", strings.Join(names(ds), ", "))
		}
		if o.MakeLabRoot {
			for _, d := range lab {
				if err := makeLabRoot(o.StateDir, ds, d.Name); err != nil {
					return nil, err
				}
			}
		}
		k, err := softwareKeys(o.StateDir, ds, len(lab) > 0)
		if err != nil {
			return nil, err
		}
		ks.stops = append(ks.stops, k.Stop)
		for _, d := range ds {
			ks.clients[d.Name] = k.Keys
		}
	}
	if ds := byDriver[DriverSocket]; len(ds) > 0 {
		if o.Socket == "" {
			return nil, fmt.Errorf("--key-socket is required: the purposes %s are on the key driver over a socket", strings.Join(names(ds), ", "))
		}
		c := KeySocket(o.Socket)
		for _, d := range ds {
			ks.clients[d.Name] = c
		}
	}
	if ds := byDriver[DriverAWSKMS]; len(ds) > 0 {
		if o.KMS == nil {
			return nil, errors.New("atoomx: a purpose is on AWS KMS and there is no KMS client")
		}
		api, err := o.KMS()
		if err != nil {
			return nil, fmt.Errorf("aws kms: %w", err)
		}
		k, err := AWSKMSKeys(api, ds, o.AliasPrefix, kmsKeys)
		if err != nil {
			return nil, err
		}
		ks.stops = append(ks.stops, k.Stop)
		for _, d := range ds {
			ks.clients[d.Name] = k.Keys
		}
	}
	ok = true
	return ks, nil
}

// AWSKMSKeys mounts atoom's key/awskms driver over a KMS client, with the purposes it holds. A purpose that keyIDs names is the
// KMS key named (key ID, ARN or alias name); any other is found by its alias, alias/<aliasPrefix>/<purpose>. The driver never
// makes a key.
func AWSKMSKeys(api awskms.API, purposes []purpose.Declaration, aliasPrefix string, keyIDs map[string]string) (*Keys, error) {
	svc, err := awskms.New(awskms.Options{KMS: api, Purposes: purposes, AliasPrefix: aliasPrefix, KeyIDs: keyIDs})
	if err != nil {
		return nil, err
	}
	path, h := svc.Handler()
	hc, stop := Mount(path, h)
	return &Keys{Keys: keyv1alpha1connect.NewKeyStoreServiceClient(hc, "http://key", call.ClientOptions()...), Stop: stop}, nil
}
