// Package sshagent filters the SSH agent protocol between a coi container and
// the host's ssh-agent. It forwards only identity listing and signing, so a
// container can use the forwarded keys to authenticate and sign but cannot add
// keys to, remove keys from, lock or otherwise change the host agent. Every
// other request is answered with a failure and never reaches the host agent.
package sshagent

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

// SSH agent protocol message types. Only the two below are forwarded to the
// host agent; every other request is answered locally with agentFailure.
const (
	agentFailure = 5

	requestIdentities = 11
	signRequest       = 13
)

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
// through dialAgent, forwarding only requestIdentities and signRequest and
// answering every other request with a failure. It returns when ctx is
// cancelled (which closes ln, every open container connection and every
// agent connection they hold) or ln is closed, after its per-connection
// goroutines finish. dialAgent is called per connection on its first
// forwarded request, so a host agent that appears later is picked up without
// a restart.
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
// shutdown is held by a client that is gone. track/untrack register the agent
// connection so ctx cancel can close it too.
func serveConn(ctx context.Context, conn net.Conn, dialAgent func() (net.Conn, error), track, untrack func(net.Conn)) {
	defer conn.Close()

	var mu sync.Mutex
	var agent net.Conn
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
			if len(r.body) == 0 || !allowed(r.body[0]) {
				if _, err := conn.Write(failureFrame); err != nil {
					return
				}
				continue
			}
			mu.Lock()
			a := agent
			mu.Unlock()
			if a == nil {
				var err error
				a, err = dialAgent()
				if err != nil {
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
				// point, so drop it: answer a failure now and redial on the
				// next request.
				killAgent()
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

// allowed reports whether an agent request of the given type is forwarded.
func allowed(requestType byte) bool {
	return requestType == requestIdentities || requestType == signRequest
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
