// Command kms-double serves session's KMS double (internal/kmstest) in a process of its own, for `just test-shapes`. It holds one
// root key and one wrapping key in memory, checks no signature and no identity, and forgets both keys when it stops. It is a test
// double: no release builds it, and it belongs nowhere near a deployment.
//
//	kms-double --root alias/session/docs/root --wrapping alias/session/docs/wrapping
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/truvity/session/internal/kmstest"
)

func main() {
	listen := flag.String("listen", ":4599", "the address to listen on")
	root := flag.String("root", "", "the alias of the root key")
	wrapping := flag.String("wrapping", "", "the alias of the wrapping key")
	flag.Parse()
	k := kmstest.New()
	k.AddRootKey(*root)
	k.AddAgreementKey(*wrapping)
	server := &http.Server{Addr: *listen, Handler: kmstest.Handler(k), ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServe())
}
