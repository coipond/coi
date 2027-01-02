// Package sshagent filters the SSH agent protocol between a coi container and
// the host's ssh-agent. It forwards identity listing, signing, and the
// session-bind extension request, so a container can use the forwarded keys
// to authenticate and sign — including keys added with a destination
// constraint — but cannot add keys to, remove keys from, lock or otherwise
// change the host agent. Every other request is answered with a failure and
// never reaches the host agent.
package sshagent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

// SSH agent protocol message types. Only the ones below are forwarded to the
// host agent; every other request is answered locally with agentFailure.
const (
	agentFailure = 5

	requestIdentities = 11
	signRequest       = 13
	extensionRequest  = 27
)

// sessionBindName is the wire form of the one extension request that is
// forwarded: "session-bind@openssh.com" behind its 4-byte length prefix, so
// a shorter, longer or truncated name cannot match. It ties the agent
// connection to one SSH session; keys added with a destination constraint
// need that record to sign.
var sessionBindName = []byte("\x00\x00\x00\x18session-bind@openssh.com")

// maxFrame is OpenSSH's AGENT_MAX_LEN: the largest agent packet either side
// may send. A larger claimed length is refused without being read, so a
// container cannot make the relay allocate for a length it never sends.
const maxFrame = 256 * 1024

// maxConns bounds how many container connections one relay serves at once.
// Extra connections are closed at once rather than queued.
const maxConns = 64

// errBadFrame reports a packet whose declared length is zero or over maxFrame.
// A stream that carries one cannot be framed again, so the connection ends.
var errBadFrame = errors.New("ssh agent: malformed frame length")

// failureFrame is the SSH_AGENT_FAILURE reply: a one-byte body in its length
// prefix. It is what a refused request and any agent error answer with.
var failureFrame = []byte{0x00, 0x00, 0x00, 0x01, agentFailure}

// Serve accepts agent connections on ln and proxies each to the host agent
// through dialAgent, forwarding requestIdentities, signRequest and the
// session-bind extension and answering every other request with a failure.
// It returns when ctx is cancelled (which closes ln, every open container
// connection and every agent connection they hold) or ln is closed, after its
// per-connection goroutines finish. dialAgent is called per connection on its
// first forwarded request, so a host agent that appears later is picked up
// without a restart.
func Serve(ctx context.Context, ln net.Listener, dialAgent func() (net.Conn, error)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var mu sync.Mutex
	live := make(map[net.Conn]struct{})
	track := func(c net.Conn) {
		mu.Lock()
		live[c] = struct{}{}
		mu.Unlock()
	}
	untrack := func(c net.Conn) {
		mu.Lock()
		delete(live, c)
		mu.Unlock()
	}
	var nconns int
	var wg sync.WaitGroup

	go func() {
		defer cancel()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if nconns >= maxConns {
				mu.Unlock()
				_ = conn.Close()
				continue
			}
			nconns++
			mu.Unlock()
			track(conn)
			wg.Add(1)
			go func() {
				defer wg.Done()
				serveConn(ctx, conn, dialAgent, track, untrack)
				untrack(conn)
				mu.Lock()
				nconns--
				mu.Unlock()
			}()
		}
	}()

	<-ctx.Done()
	_ = ln.Close()
	mu.Lock()
	for c := range live {
		_ = c.Close()
	}
	mu.Unlock()
	wg.Wait()
	return ctx.Err()
}

// serveConn reads requests from a container connection and either forwards
// them to the host agent or answers them locally, until the connection
// closes, ctx is cancelled, or a frame cannot be framed. A reader goroutine
// owns the client side: when the client leaves while a request is still
// waiting on the agent (a confirmation prompt, a hardware-key touch), the
// agent connection is closed, so neither the connection slot nor the relay's
// shutdown is held by a client that is gone. Once the client has sent a
// session-bind, a failed agent connection ends the client connection too:
// the bind lives on that agent connection and a redial cannot replay it.
// track/untrack register the agent connection so ctx cancel can close it too.
func serveConn(ctx context.Context, conn net.Conn, dialAgent func() (net.Conn, error), track, untrack func(net.Conn)) {
	defer conn.Close()

	var mu sync.Mutex
	var agent net.Conn
	bound := false
	readerDone := false
	killAgent := func() {
		mu.Lock()
		defer mu.Unlock()
		if agent != nil {
			untrack(agent)
			_ = agent.Close()
			agent = nil
		}
	}
	defer killAgent()

	type request struct {
		body []byte
	}
	reqs := make(chan request)
	// loopDone closes when the loop below returns (e.g. a write to the
	// client failed). Without it a reader holding a request would block on
	// the send until the relay exits, keeping its frame of up to 256 KiB
	// alive after the slot was already freed.
	loopDone := make(chan struct{})
	defer close(loopDone)
	go func() {
		// When the client leaves (or ctx ends) while a request is still
		// waiting on the agent, closing the agent connection here is what
		// unblocks the exchange below and frees the slot. readerDone tells
		// the loop below that the client is gone even when it leaves before
		// an agent connection exists yet.
		defer func() {
			mu.Lock()
			readerDone = true
			mu.Unlock()
			close(reqs)
			killAgent()
		}()
		for {
			body, err := readFrame(conn)
			if err != nil {
				return
			}
			select {
			case reqs <- request{body: body}:
			case <-ctx.Done():
				return
			case <-loopDone:
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case r, ok := <-reqs:
			if !ok {
				return // client left; the deferred killAgent drops a pending request
			}
			if !allowed(r.body) {
				if _, err := conn.Write(failureFrame); err != nil {
					return
				}
				continue
			}
			if isSessionBind(r.body) {
				// The agent records the bind on this connection whatever
				// its reply, so from here a lost agent connection cannot
				// be replaced invisibly.
				bound = true
			}
			mu.Lock()
			a := agent
			mu.Unlock()
			if a == nil {
				var err error
				a, err = dialAgent()
				if err != nil {
					if bound {
						return
					}
					if _, werr := conn.Write(failureFrame); werr != nil {
						return
					}
					continue
				}
				track(a)
				mu.Lock()
				agent = a
				gone := readerDone
				mu.Unlock()
				if gone {
					// The client left while this request was being taken
					// off the channel: drop the agent connection we just
					// opened instead of exchanging with nobody listening.
					killAgent()
					return
				}
			}
			reply, err := exchange(a, r.body)
			if err != nil {
				// A failed exchange leaves the agent stream at an unknown
				// point, so drop it. An unbound client gets a failure and
				// redials on the next request; a bound one is closed, as
				// its session-bind lived on that agent connection.
				killAgent()
				if bound {
					return
				}
				if _, werr := conn.Write(failureFrame); werr != nil {
					return
				}
				continue
			}
			if _, err := conn.Write(reply); err != nil {
				return
			}
		}
	}
}

// allowed reports whether an agent request body is forwarded: identity
// listing, signing, or the session-bind extension under its exact name.
func allowed(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	switch body[0] {
	case requestIdentities, signRequest:
		return true
	case extensionRequest:
		return isSessionBind(body)
	}
	return false
}

// isSessionBind reports whether body is an extension request for the one
// extension that is forwarded. The name is compared with its wire length
// prefix, so a shorter, longer or truncated name cannot match.
func isSessionBind(body []byte) bool {
	return body[0] == extensionRequest && bytes.HasPrefix(body[1:], sessionBindName)
}

// exchange forwards one request body to the agent and returns its full reply
// frame (length prefix and body), so the caller can copy it back verbatim.
func exchange(agent net.Conn, body []byte) ([]byte, error) {
	if err := writeFrame(agent, body); err != nil {
		return nil, err
	}
	return readFrameWithHeader(agent)
}

// readFrame reads one agent packet and returns its body. A length of zero or
// above maxFrame is refused with errBadFrame before any allocation for it.
func readFrame(r io.Reader) ([]byte, error) {
	body, err := readFrameWithHeader(r)
	if err != nil {
		return nil, err
	}
	return body[4:], nil
}

// readFrameWithHeader reads one agent packet and returns the whole frame,
// length prefix included, so a forwarded reply can be copied unchanged.
func readFrameWithHeader(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxFrame {
		return nil, errBadFrame
	}
	frame := make([]byte, 4+n)
	copy(frame, hdr[:])
	if _, err := io.ReadFull(r, frame[4:]); err != nil {
		return nil, err
	}
	return frame, nil
}

// writeFrame writes one agent packet: a big-endian length then body.
func writeFrame(w io.Writer, body []byte) error {
	frame := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(frame, uint32(len(body))) //nolint:gosec // G115: readFrame caps a body at maxFrame
	copy(frame[4:], body)
	_, err := w.Write(frame)
	return err
}
