package socks4

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordConn records what is written to it, one entry per write.
type recordConn struct {
	net.Conn
	mu     sync.Mutex
	writes []string
}

func (c *recordConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, string(b))
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *recordConn) recorded() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return fmt.Sprintf("%q", c.writes)
}

// listenEcho accepts connections that send back what they receive.
func listenEcho(tb testing.TB) net.Addr {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return l.Addr()
}

// echoServer returns a server whose connections all go to an echo listener.
func echoServer(tb testing.TB) *Server {
	target := listenEcho(tb)
	server := NewServer()
	server.ProxyDial = func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("tcp4", target.String())
	}
	return server
}

func TestHandshakeWritesEachMessageAtOnce(t *testing.T) {
	for address, want := range map[string]string{
		"example.com:80": "\x04\x01\x00\x50\x00\x00\x00\x01me\x00example.com\x00",
		"192.0.2.7:80":   "\x04\x01\x00\x50\xc0\x00\x02\x07me\x00",
	} {
		t.Run(address, func(t *testing.T) {
			near, far := net.Pipe()
			client, served := &recordConn{Conn: near}, &recordConn{Conn: far}
			server := echoServer(t)
			server.Authentication = UserAuth("me")
			go server.ServeConn(served)

			dialer, err := NewDialer("socks4a://me@192.0.2.1:1080")
			if err != nil {
				t.Fatal(err)
			}
			dialer.ProxyDial = func(context.Context, string, string) (net.Conn, error) { return client, nil }
			conn, err := dialer.Dial("tcp", address)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if got, want := client.recorded(), fmt.Sprintf("%q", []string{want}); got != want {
				t.Errorf("the client wrote %s, want %s", got, want)
			}
			served.mu.Lock()
			defer served.mu.Unlock()
			if w := served.writes; len(w) != 1 || len(w[0]) != 8 || w[0][:2] != "\x00\x5a" || w[0][4:] != "\x7f\x00\x00\x01" {
				t.Errorf("the server wrote %q, want one granted reply", w)
			}
		})
	}
}

// noDeadlineConn has no deadlines, as a conn through SSH.
type noDeadlineConn struct{ net.Conn }

func (noDeadlineConn) SetDeadline(time.Time) error { return errors.New("no deadlines") }

// A proxy that never answers holds a dial no longer than its context or its timeout.
func TestDialEndsWithContext(t *testing.T) {
	plain := func(c net.Conn) net.Conn { return c }
	noDeadline := func(c net.Conn) net.Conn { return noDeadlineConn{c} }
	for name, scenario := range map[string]struct {
		wrap    func(net.Conn) net.Conn
		timeout time.Duration
		cancel  bool
		want    error
	}{
		"canceled":                      {wrap: plain, cancel: true, want: context.Canceled},
		"canceled without deadlines":    {wrap: noDeadline, cancel: true, want: context.Canceled},
		"past timeout":                  {wrap: plain, timeout: 20 * time.Millisecond, want: os.ErrDeadlineExceeded},
		"past timeout without deadline": {wrap: noDeadline, timeout: 20 * time.Millisecond, want: os.ErrDeadlineExceeded},
	} {
		t.Run(name, func(t *testing.T) {
			near, far := net.Pipe()
			defer far.Close()
			drained := make(chan struct{})
			go func() {
				defer close(drained)
				io.Copy(io.Discard, far)
			}()
			dialer := &Dialer{Timeout: scenario.timeout, ProxyDial: func(context.Context, string, string) (net.Conn, error) {
				return scenario.wrap(near), nil
			}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if scenario.cancel {
				time.AfterFunc(20*time.Millisecond, cancel)
			}
			done := make(chan error, 1)
			go func() {
				_, err := dialer.DialContext(ctx, "tcp", "192.0.2.1:80")
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, scenario.want) {
					t.Fatalf("the dial fails with %v, want %v", err, scenario.want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the dial goes on")
			}
			select {
			case <-drained:
			case <-time.After(5 * time.Second):
				t.Fatal("the conn to the proxy stays open")
			}
		})
	}
}

// A proxy that refuses may close the conn after the code of its reply.
func TestDialRefusedInShort(t *testing.T) {
	for _, code := range []reply{rejectedReply, noIdentdReply, invalidUserReply} {
		near, far := net.Pipe()
		go func() {
			defer far.Close()
			io.ReadFull(far, make([]byte, 2))
			readAddrAndUser(far)
			far.Write([]byte{0, byte(code)})
		}()
		dialer := &Dialer{ProxyDial: func(context.Context, string, string) (net.Conn, error) { return near, nil }}
		conn, err := dialer.Dial("tcp", "192.0.2.1:80")
		if err == nil {
			conn.Close()
			t.Fatalf("the dial succeeds, want %q", code)
		}
		if want := code.String(); !strings.Contains(err.Error(), want) {
			t.Errorf("the dial fails with %q, want %q in it", err, want)
		}
	}
}

// A conn is not closed by a context that ends after its dial.
func TestDialOutlivesContext(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go echoServer(t).Serve(l)
	dialer, err := NewDialer("socks4://" + l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	conn, err := dialer.DialContext(ctx, "tcp", "192.0.2.1:80")
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err := io.ReadFull(conn, b); err != nil || string(b) != "data" {
		t.Fatalf("read %q, %v, want the data sent", b, err)
	}
}

// BenchmarkConnect is a dial through the server, one byte there and back, and
// a close.
func BenchmarkConnect(b *testing.B) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	go echoServer(b).Serve(l)

	dialer, err := NewDialer("socks4a://user@" + l.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	for _, address := range []string{"192.0.2.7:80", "www.example.com:80"} {
		b.Run(address, func(b *testing.B) {
			b.ReportAllocs()
			buf := make([]byte, 1)
			for i := 0; i < b.N; i++ {
				conn, err := dialer.Dial("tcp", address)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := conn.Write(buf); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(conn, buf); err != nil {
					b.Fatal(err)
				}
				conn.Close()
			}
		})
	}
}
