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
// cancelled (which closes ln and every open connection) or ln is closed, after
// its per-connection goroutines finish. dialAgent is called per connection on
// its first forwarded request, so a host agent that appears later is picked
// up without a restart.
func Serve(ctx context.Context, ln net.Listener, dialAgent func() (net.Conn, error)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})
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
			conns[conn] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				serveConn(ctx, conn, dialAgent)
				mu.Lock()
				delete(conns, conn)
				nconns--
				mu.Unlock()
			}()
		}
	}()

	<-ctx.Done()
	_ = ln.Close()
	mu.Lock()
	for c := range conns {
		_ = c.Close()
	}
	mu.Unlock()
	wg.Wait()
	return ctx.Err()
}

// serveConn reads one request at a time from a container connection and either
// forwards it to the host agent or answers it locally, until the connection
// closes, ctx is cancelled, or a frame cannot be framed.
func serveConn(ctx context.Context, conn net.Conn, dialAgent func() (net.Conn, error)) {
	defer conn.Close()
	var agent net.Conn
	defer func() {
		if agent != nil {
			_ = agent.Close()
		}
	}()
	for {
		if ctx.Err() != nil {
			return
		}
		body, err := readFrame(conn)
		if err != nil {
			return
		}
		if len(body) == 0 || !allowed(body[0]) {
			if _, err := conn.Write(failureFrame); err != nil {
				return
			}
			continue
		}
		if agent == nil {
			agent, err = dialAgent()
			if err != nil {
				if _, werr := conn.Write(failureFrame); werr != nil {
					return
				}
				continue
			}
		}
		reply, err := exchange(agent, body)
		if err != nil {
			// A failed exchange leaves the agent stream at an unknown point,
			// so drop it: answer a failure now and redial on the next request.
			_ = agent.Close()
			agent = nil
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
	binary.BigEndian.PutUint32(frame, uint32(len(body)))
	copy(frame[4:], body)
	_, err := w.Write(frame)
	return err
}
