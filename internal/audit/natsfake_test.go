package audit_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeNATS is the part of a NATS server with JetStream that an emit meets: it takes connections by token, ends them, stores each
// published message once by its Nats-Msg-Id, as a stream does within its duplicate window, and answers with its acknowledgement. The
// tests steer it and wait for its events, so nothing in them waits for a guessed time.
type fakeNATS struct {
	t  *testing.T
	ln net.Listener

	mu     sync.Mutex
	token  string // the token that is good; empty refuses every one
	conns  map[*fakeConn]bool
	stored map[string]int // the copies that came, by message id
	silent bool           // takes a message and says nothing, and keeps nothing
	onPub  func()         // called once, for the next message, which is then lost

	connects chan bool     // each CONNECT, and whether it was accepted
	pubs     chan struct{} // each message that came
}

type fakeConn struct {
	net.Conn
	mu   sync.Mutex
	subs map[string]string // subject to sid
	ok   bool
}

func (c *fakeConn) say(format string, a ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, _ = fmt.Fprintf(c.Conn, format, a...)
}

func newFakeNATS(t *testing.T, token string) *fakeNATS {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeNATS{t: t, ln: ln, token: token, conns: map[*fakeConn]bool{}, stored: map[string]int{}, connects: make(chan bool, 1000),
		pubs: make(chan struct{}, 1000)}
	t.Cleanup(func() { _ = ln.Close(); f.drop("") })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(&fakeConn{Conn: conn, subs: map[string]string{}})
		}
	}()
	return f
}

func (f *fakeNATS) url() string { return "nats://" + f.ln.Addr().String() }

// set changes the server under its lock.
func (f *fakeNATS) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// drop ends every connection, with the error line when it is not empty.
func (f *fakeNATS) drop(errLine string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for c := range f.conns {
		if errLine != "" {
			c.say("-ERR '%s'\r\n", errLine)
		}
		_ = c.Close()
		delete(f.conns, c)
	}
}

// expire ends every connection as a server does when the credential that opened it expires.
func (f *fakeNATS) expire() { f.drop("User Authentication Expired") }

// copies are the messages that are stored, and how many copies of each came.
func (f *fakeNATS) copies() map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]int{}
	for id, n := range f.stored {
		out[id] = n
	}
	return out
}

// connected waits for the next CONNECT and wants it accepted or refused.
func (f *fakeNATS) connected(want bool) {
	f.t.Helper()
	select {
	case got := <-f.connects:
		if got != want {
			f.t.Fatalf("a connection was accepted: %v, want %v", got, want)
		}
	case <-time.After(20 * time.Second):
		f.t.Fatal("session does not connect again")
	}
}

func (f *fakeNATS) serve(c *fakeConn) {
	defer func() { _ = c.Close() }()
	c.say("INFO {\"server_id\":\"fake\",\"version\":\"2.15.2\",\"headers\":true,\"auth_required\":true,\"max_payload\":1048576,\"proto\":1}\r\n")
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		op, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		args := strings.Fields(rest)
		switch strings.ToUpper(op) {
		case "CONNECT":
			var o struct {
				Token string `json:"auth_token"`
			}
			_ = json.Unmarshal([]byte(rest), &o)
			f.mu.Lock()
			c.ok = f.token != "" && o.Token == f.token
			if c.ok {
				f.conns[c] = true
			}
			f.mu.Unlock()
			if !c.ok {
				c.say("-ERR 'Authorization Violation'\r\n")
				f.connects <- false
				return
			}
			f.connects <- true
		case "PING":
			c.say("PONG\r\n")
		case "SUB":
			c.mu.Lock()
			c.subs[args[0]] = args[len(args)-1]
			c.mu.Unlock()
		case "HPUB":
			if !f.published(c, r, args) {
				return
			}
		}
	}
}

// published reads one message, HPUB <subject> <reply> <header bytes> <bytes>, and answers it. It says whether the connection goes on.
func (f *fakeNATS) published(c *fakeConn, r *bufio.Reader, args []string) bool {
	head, _ := strconv.Atoi(args[len(args)-2])
	size, _ := strconv.Atoi(args[len(args)-1])
	body := make([]byte, size+2)
	if _, err := io.ReadFull(r, body); err != nil {
		return false
	}
	_, lines, _ := strings.Cut(string(body[:head]), "\r\n")
	h, _ := textproto.NewReader(bufio.NewReader(strings.NewReader(lines))).ReadMIMEHeader()
	id := h.Get("Nats-Msg-Id")
	f.mu.Lock()
	next, silent := f.onPub, f.silent
	f.onPub = nil
	if next == nil && !silent {
		f.stored[id]++
	}
	seq, twice := len(f.stored), f.stored[id] > 1
	f.mu.Unlock()
	f.pubs <- struct{}{}
	if next != nil {
		next()
		return true
	}
	if silent {
		return true
	}
	ack := fmt.Sprintf(`{"stream":"audit","seq":%d,"duplicate":%v}`, seq, twice)
	reply := args[1]
	c.mu.Lock()
	sid := ""
	for subject, s := range c.subs {
		if subject == reply || strings.HasSuffix(subject, "*") && strings.HasPrefix(reply, strings.TrimSuffix(subject, "*")) {
			sid = s
		}
	}
	c.mu.Unlock()
	c.say("MSG %s %s %d\r\n%s\r\n", reply, sid, len(ack), ack)
	return true
}
