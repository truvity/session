package atoomx

import (
	"connectrpc.com/connect"

	"github.com/truvity/atoom/common/call"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/socket"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

// A driver that runs as a process of its own is reached over a UNIX socket with the same generated client as a driver in this
// process (decisions 0006 and 0044): atoom's thin mains serve the port's contract on the socket, HTTP/2 without TLS, behind
// atoom's socket guard, which admits the uid of the server unless it is told otherwise (--allow-uid). Nothing is dialled until the
// first call, so a driver that is not up yet is an unavailable call, and the client dials again at the next one.

// StoreSocket is the client of an item-port driver on the UNIX socket at path: atoom's rqlite thin main (store-rqlite serve
// --socket), or any other store driver's. The options are the generated client's (a test puts an interceptor on it).
func StoreSocket(path string, opts ...connect.ClientOption) *Store {
	return &Store{
		Items: storev1alpha1connect.NewItemServiceClient(socket.Client(path), "http://store", append(call.ClientOptions(), opts...)...),
		Stop:  func() {},
	}
}

// KeySocket is the client of a key-port driver on the UNIX socket at path: atoom's key/software or key/yubikeypiv thin main. The
// driver holds the purposes its host declared (its --purposes file), and session asks for its own; `session purposes` writes the
// declaration of them.
func KeySocket(path string) keyv1alpha1connect.KeyStoreServiceClient {
	return keyv1alpha1connect.NewKeyStoreServiceClient(socket.Client(path), "http://key", call.ClientOptions()...)
}

// SocketKeys is a key set whose every purpose is held by the key driver on the socket at path, for a test or a tool that mounts no
// driver of its own.
func SocketKeys(path string, slots []KeySlot) *KeySet {
	c := KeySocket(path)
	ks := &KeySet{clients: map[string]keyv1alpha1connect.KeyStoreServiceClient{}, drivers: map[string]string{}}
	for _, k := range slots {
		ks.clients[k.Declaration.Name] = c
		ks.drivers[k.Declaration.Name] = DriverSocket
	}
	return ks
}
