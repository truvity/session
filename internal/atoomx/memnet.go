// Package atoomx mounts atoom drivers in this process. Every port is called through its generated ConnectRPC client, also when
// the driver runs here (decision 0006): the driver's handler is served on an in-memory transport and the client dials it. atoom's
// socket module gives the transport (socket.InProcess, since atoom 0.3.0), which Mount calls; session keeps no copy of it.
package atoomx

import (
	"net/http"

	"github.com/truvity/atoom/socket"
)

// Mount serves h at path on an in-memory transport. It returns the http.Client that reaches it and a function that stops it.
// socket.InProcess gives the handler the correlation id of the call; the Connect handler reads the caller's deadline on its own.
func Mount(path string, h http.Handler) (*http.Client, func()) {
	return socket.InProcess(path, h)
}
