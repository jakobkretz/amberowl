package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	connectTime = 30 * time.Second
	// lingerTime is how long one side may stay silent after the other has closed.
	lingerTime = 60 * time.Second
)

var errTooLong = errors.New("the head of the request is too long")

type proxy struct {
	ca       *authority
	out      *recorder
	port     int // its own
	sessions tls.ClientSessionCache
	buffers  sync.Pool
}

func newProxy(ca *authority, out *recorder, port int) *proxy {
	return &proxy{
		ca: ca, out: out, port: port, sessions: tls.NewLRUClientSessionCache(1000),
		buffers: sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }},
	}
}

// halfCloser is a connection whose sending side can be closed alone.
type halfCloser interface {
	net.Conn
	CloseWrite() error
}

// peeked is a connection of which the first bytes were read already.
type peeked struct {
	*net.TCPConn
	r *bufio.Reader
}

func (p peeked) Read(b []byte) (int, error) { return p.r.Read(b) }

func (p *proxy) dial(host string, port int) (*net.TCPConn, error) {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), connectTime)
	if err != nil {
		return nil, err
	}
	conn := c.(*net.TCPConn)
	to, from := conn.RemoteAddr().(*net.TCPAddr), conn.LocalAddr().(*net.TCPAddr)
	if to.Port == p.port && (to.IP.IsLoopback() || to.IP.Equal(from.IP)) {
		conn.Close()
		return nil, errors.New("the proxy does not connect to itself")
	}
	return conn, nil
}

func (p *proxy) serve(c *net.TCPConn) {
	defer c.Close()
	client := peeked{c, bufio.NewReaderSize(c, 4<<10)}
	var to *plainTarget
	defer func() {
		if to != nil {
			to.close(noteClientLeft)
		}
	}()
	for {
		head, err := readHead(client.r)
		if err != nil {
			if errors.Is(err, errTooLong) {
				refuse(c, "431 Request Header Fields Too Large", err.Error())
			}
			return
		}
		method, target := requestLine(head)
		if strings.EqualFold(method, "CONNECT") {
			if to != nil {
				to.close(noteClientLeft)
				to = nil
			}
			p.connect(client, target, head)
			return
		}
		host, port, out, err := origin(head)
		if err != nil {
			refuse(c, "400 Bad Request", err.Error())
			return
		}
		if to == nil || to.s.host != host || to.s.port != port {
			if to != nil {
				to.close(noteClientLeft)
			}
			if to, err = p.plain(c, host, port); err != nil {
				p.failed(host, port, false, out, err)
				refuse(c, "502 Bad Gateway", err.Error())
				return
			}
		}
		if !to.send(out) || !p.passBody(client, to, out) {
			return
		}
	}
}

// readHead reads up to the empty line after a head.
func readHead(r *bufio.Reader) ([]byte, error) {
	var head []byte
	for {
		line, err := r.ReadSlice('\n')
		if len(head) == 0 && len(bytes.Trim(line, "\r\n")) == 0 && err == nil {
			continue
		}
		head = append(head, line...)
		if len(head) > bodyLimit {
			return nil, errTooLong
		}
		if err == nil && (len(line) == 1 || len(line) == 2 && line[0] == '\r') {
			if n := len(head) - len(line); head[n-1] == '\n' {
				return head, nil
			}
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

// origin turns "GET http://host/path" into "GET /path", as the client would have sent it
// without a proxy. Nothing else in the head changes, except that Proxy-Connection goes.
func origin(head []byte) (host string, port int, out []byte, err error) {
	const scheme = "http://"
	bad := errors.New("this is a proxy: a request needs an address like http://host/path")
	space := bytes.IndexByte(head, ' ')
	if space < 0 || len(head) < space+1+len(scheme) || !strings.EqualFold(string(head[space+1:space+1+len(scheme)]), scheme) {
		return "", 0, nil, bad
	}
	rest := head[space+1+len(scheme):]
	end := bytes.IndexAny(rest, "/?# \r\n")
	if end <= 0 {
		return "", 0, nil, bad
	}
	address := string(rest[:end])
	address = address[strings.LastIndexByte(address, '@')+1:]
	if host, port, err = splitAddress(address, 80); err != nil {
		return "", 0, nil, err
	}
	out = append(out, head[:space+1]...)
	if rest[end] != '/' {
		out = append(out, '/')
	}
	rest = rest[end:]
	line := bytes.IndexByte(rest, '\n') + 1
	out = append(out, rest[:line]...)
	for rest = rest[line:]; len(rest) > 0; rest = rest[line:] {
		line = bytes.IndexByte(rest, '\n') + 1
		if !bytes.HasPrefix(bytes.ToLower(rest[:line]), []byte("proxy-connection:")) {
			out = append(out, rest[:line]...)
		}
	}
	return host, port, out, nil
}

func splitAddress(address string, port int) (string, int, error) {
	host := address
	if i := strings.LastIndexByte(address, ':'); i > strings.LastIndexByte(address, ']') {
		n, err := strconv.ParseUint(address[i+1:], 10, 16)
		if err != nil || n == 0 {
			return "", 0, fmt.Errorf("%q is no address with a port", address)
		}
		host, port = address[:i], int(n)
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" {
		return "", 0, fmt.Errorf("%q has no host", address)
	}
	return host, port, nil
}

func refuse(c net.Conn, status, problem string) {
	body := "amberowl proxy: " + problem + "\n"
	fmt.Fprintf(c, "HTTP/1.1 %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, len(body), body)
}

// failed records a request that did not reach its target.
func (p *proxy) failed(host string, port int, isTLS bool, request []byte, problem error) {
	s := p.out.session(host, port, isTLS)
	if len(request) > 0 {
		s.see(true, request)
	}
	s.end(false, problem.Error())
}

// --- plain HTTP, request by request ---

type plainTarget struct {
	conn *net.TCPConn
	s    *session
}

func (p *proxy) plain(client *net.TCPConn, host string, port int) (*plainTarget, error) {
	conn, err := p.dial(host, port)
	if err != nil {
		return nil, err
	}
	to := &plainTarget{conn, p.out.session(host, port, false)}
	go func() {
		written, err := p.pass(to.s, false, client, conn)
		if to.end(err == nil, leaver(written)) {
			client.Close() // the target ended it, not the change to another host
		}
	}()
	return to, nil
}

func (t *plainTarget) send(b []byte) bool {
	t.s.see(true, b)
	_, err := t.conn.Write(b)
	return err == nil
}

// end reports whether this call was the one that ended it.
func (t *plainTarget) end(targetEnded bool, reason string) bool {
	t.s.mu.Lock()
	first := !t.s.over
	t.s.mu.Unlock()
	t.s.end(targetEnded, reason)
	t.conn.Close()
	return first
}

func (t *plainTarget) close(reason string) { t.end(false, reason) }

// passBody passes what belongs to the request and reports whether another may follow.
func (p *proxy) passBody(client peeked, to *plainTarget, head []byte) bool {
	body := requestFraming(head)
	if !body.clear || len(values(head, "upgrade")) > 0 {
		// The target may see another end of this request, so the rest is all for it.
		body = framing{kind: untilClose}
	}
	buffer := p.buffers.Get().(*[]byte)
	defer p.buffers.Put(buffer)
	for !body.done {
		if _, err := client.r.Peek(1); err != nil {
			if errors.Is(err, io.EOF) && body.kind == untilClose {
				p.halfClosed(to)
			}
			return false
		}
		ready, _ := client.r.Peek(min(client.r.Buffered(), len(*buffer)))
		n := body.take(ready, func([]byte) {})
		if !to.send(ready[:n]) {
			return false
		}
		if _, err := client.r.Discard(n); err != nil {
			return false
		}
	}
	return true
}

// halfClosed waits for the rest of the answer after the client has stopped sending.
func (p *proxy) halfClosed(to *plainTarget) {
	if to.conn.CloseWrite() != nil {
		return
	}
	for deadline := time.Now().Add(lingerTime); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		to.s.mu.Lock()
		over := to.s.over
		to.s.mu.Unlock()
		if over {
			return
		}
	}
}

// --- tunnels ---

func (p *proxy) connect(client peeked, address string, head []byte) {
	host, port, err := splitAddress(address, 443)
	if err != nil {
		refuse(client, "400 Bad Request", err.Error())
		return
	}
	target, err := p.dial(host, port)
	if err != nil {
		p.failed(host, port, false, head, err)
		refuse(client, "502 Bad Gateway", err.Error())
		return
	}
	defer target.Close()
	if _, err = io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	first, err := client.r.Peek(1)
	if err != nil {
		return
	}
	if first[0] != 0x16 { // no TLS
		p.relay(p.out.session(host, port, false), client, target)
		return
	}
	p.intercept(client, target, host, port)
}

// intercept speaks TLS with both sides. The target chooses the protocol first, so the
// client gets exactly what it would have got without the proxy.
func (p *proxy) intercept(client peeked, target *net.TCPConn, host string, port int) {
	var toTarget *tls.Conn
	var problem error
	deadline := time.Now().Add(connectTime)
	_, _ = client.SetDeadline(deadline), target.SetDeadline(deadline)
	toClient := tls.Server(client, &tls.Config{MinVersion: tls.VersionTLS10, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		toTarget = tls.Client(target, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // targets of a test often have bad certificates
			ServerName:         hello.ServerName,
			NextProtos:         hello.SupportedProtos,
			ClientSessionCache: p.sessions,
			MinVersion:         tls.VersionTLS10,
			CipherSuites:       allCiphers(),
			CurvePreferences:   curves,
			Renegotiation:      tls.RenegotiateFreelyAsClient,
		})
		name, protocol := hello.ServerName, ""
		if name == "" {
			name = host
		}
		if problem = toTarget.Handshake(); problem == nil {
			protocol = toTarget.ConnectionState().NegotiatedProtocol
		} else if len(hello.SupportedProtos) > 0 {
			protocol = "http/1.1" // for the message that says what went wrong
		}
		return p.ca.config(name, protocol)
	}})
	err := toClient.Handshake()
	_, _ = client.SetDeadline(time.Time{}), target.SetDeadline(time.Time{})
	if problem != nil {
		problem = fmt.Errorf("TLS with %s failed: %w", host, problem)
		var request []byte
		if err == nil {
			_ = client.SetDeadline(deadline)
			if request, err = readHead(bufio.NewReader(toClient)); err == nil {
				defer refuse(toClient, "502 Bad Gateway", problem.Error())
			}
		}
		p.failed(host, port, true, request, problem)
		return
	}
	s := p.out.session(host, port, true)
	if err != nil {
		s.end(false, "TLS with the client failed: "+err.Error())
		return
	}
	if toTarget.ConnectionState().NegotiatedProtocol == "h2" {
		next := newHTTP2(s)
		next.client.skip = len(preface)
		s.mu.Lock()
		s.reader = next
		s.mu.Unlock()
	}
	p.relay(s, toClient, toTarget)
}

// relay passes bytes in both directions until both sides are done.
func (p *proxy) relay(s *session, client, target halfCloser) {
	over := make(chan struct{})
	go func() {
		defer close(over)
		written, err := p.pass(s, false, client, target)
		s.end(err == nil, leaver(written))
		if err != nil || client.CloseWrite() != nil {
			client.Close()
			return
		}
		_ = client.SetReadDeadline(time.Now().Add(lingerTime))
	}()
	written, err := p.pass(s, true, target, client)
	if err == nil && written && target.CloseWrite() == nil {
		_ = target.SetReadDeadline(time.Now().Add(lingerTime))
	} else {
		s.end(false, noteClientLeft)
		target.Close()
	}
	<-over
}

// leaver names who ended the exchange when nothing more goes from the target to the client.
func leaver(written bool) string {
	if written {
		return noteTargetLeft
	}
	return noteClientLeft
}

// pass copies one direction. written is false when the receiver is gone; err is nil when
// the sender ended properly.
func (p *proxy) pass(s *session, fromClient bool, to io.Writer, from io.Reader) (written bool, err error) {
	buffer := p.buffers.Get().(*[]byte)
	defer p.buffers.Put(buffer)
	for {
		n, err := from.Read(*buffer)
		if n > 0 {
			// Recorded first: the answer to these bytes must not be seen before them.
			s.see(fromClient, (*buffer)[:n])
			if _, writeErr := to.Write((*buffer)[:n]); writeErr != nil {
				return false, writeErr
			}
		}
		if errors.Is(err, io.EOF) {
			return true, nil
		}
		if err != nil {
			return true, err
		}
	}
}
