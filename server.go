package socks4

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Server is accepting connections and handling the details of the SOCKS4 protocol
type Server struct {
	// Authentication is proxy authentication
	Authentication Authentication
	// ProxyDial specifies the optional proxyDial function for
	// establishing the transport connection.
	ProxyDial func(ctx context.Context, network string, address string) (net.Conn, error)
	// ProxyListenBind specifies the optional proxyListenBind function for
	// establishing the transport connection.
	ProxyListenBind func(ctx context.Context, network string, address string) (net.Listener, error)
	// ListenBindReuseTimeout is the timeout for reusing bind listener
	ListenBindReuseTimeout time.Duration
	// ListenBindAcceptTimeout is the timeout for accepting connections on bind listener
	ListenBindAcceptTimeout time.Duration
	// HandshakeTimeout is the maximum amount of time to read the request
	// from a client. Zero means no timeout.
	HandshakeTimeout time.Duration
	// reserveListenBind is a pool for reusing bind listeners across requests.
	reserveListenBind reserveListen
	// Logger error log
	Logger Logger
	// Context is default context
	Context context.Context
	// ConnContext optionally modifies the context used for a new connection,
	// as that of http.Server does: the dials and listens for the connection
	// get the context it returns, or Context if that is nil. The provided ctx
	// is Context.
	ConnContext func(ctx context.Context, conn net.Conn) context.Context
	// BytesPool getting and returning temporary bytes for use by io.CopyBuffer
	BytesPool BytesPool
}

type Logger interface {
	Println(v ...interface{})
}

// NewServer creates a new Server
func NewServer() *Server {
	return &Server{
		ListenBindReuseTimeout: time.Second / 2,
		HandshakeTimeout:       10 * time.Second,
	}
}

// ListenAndServe is used to create a listener and serve on it
func (s *Server) ListenAndServe(network, addr string) error {
	var lc net.ListenConfig
	l, err := lc.Listen(s.context(), network, addr)
	if err != nil {
		return err
	}
	return s.Serve(l)
}

// Serve is used to serve connections from a listener
func (s *Server) Serve(l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		go s.ServeConn(conn)
	}
}

// ServeConn is used to serve a single connection.
func (s *Server) ServeConn(conn net.Conn) {
	defer conn.Close()
	err := s.serveConn(conn)
	if err != nil && s.Logger != nil && !isClosedConnError(err) {
		s.Logger.Println(err)
	}
}

func (s *Server) serveConn(conn net.Conn) error {
	ctx := s.connContext(conn)
	if s.HandshakeTimeout > 0 {
		conn.SetReadDeadline(time.Now().Add(s.HandshakeTimeout))
	}
	version, err := readByte(conn)
	if err != nil {
		return err
	}
	if version != socks4Version {
		return fmt.Errorf("unsupported SOCKS version: %d", version)
	}
	req := &request{
		Conn: conn,
	}

	cmd, err := readByte(conn)
	if err != nil {
		return err
	}
	req.Command = Command(cmd)

	addr, err := readAddrAndUser(conn)
	if err != nil {
		if err := sendReply(req.Conn, rejectedReply, nil); err != nil {
			return fmt.Errorf("failed to send reply: %v", err)
		}
		return err
	}
	req.DestinationAddr = &addr.address
	req.Username = addr.Username
	if s.Authentication != nil && !s.Authentication.Auth(req.Command, req.Username) {
		if err := sendReply(req.Conn, invalidUserReply, nil); err != nil {
			return fmt.Errorf("failed to send reply: %v", err)
		}
		return errUserAuthFailed
	}
	if s.HandshakeTimeout > 0 {
		conn.SetReadDeadline(time.Time{})
	}
	return s.handle(ctx, req)
}

func (s *Server) handle(ctx context.Context, req *request) error {
	switch req.Command {
	case ConnectCommand:
		return s.handleConnect(ctx, req)
	case BindCommand:
		return s.handleBind(ctx, req)
	default:
		if err := sendReply(req.Conn, rejectedReply, nil); err != nil {
			return err
		}
		return fmt.Errorf("unsupported Command: %v", req.Command)
	}
}

func (s *Server) handleConnect(ctx context.Context, req *request) error {
	target, err := s.proxyDial(ctx, "tcp", req.DestinationAddr.Address())
	if err != nil {
		if err := sendReply(req.Conn, rejectedReply, nil); err != nil {
			return fmt.Errorf("failed to send reply: %v", err)
		}
		return fmt.Errorf("connect to %v failed: %w", req.DestinationAddr, err)
	}

	local := target.LocalAddr().(*net.TCPAddr)
	bind := address{IP: local.IP, Port: local.Port}
	if err := sendReply(req.Conn, grantedReply, &bind); err != nil {
		return fmt.Errorf("failed to send reply: %v", err)
	}

	var buf1, buf2 []byte
	if s.BytesPool != nil {
		buf1 = s.BytesPool.Get()
		buf2 = s.BytesPool.Get()
		defer func() {
			s.BytesPool.Put(buf1)
			s.BytesPool.Put(buf2)
		}()
	} else {
		buf1 = make([]byte, 32*1024)
		buf2 = make([]byte, 32*1024)
	}
	return tunnel(ctx, target, req.Conn, buf1, buf2)
}

func (s *Server) handleBind(ctx context.Context, req *request) error {
	addr := req.DestinationAddr.String()

	var listener net.Listener
	var err error
	// A listener of any port is of the client that asked for it alone.
	if s.ListenBindReuseTimeout > 0 && req.DestinationAddr.Port != 0 {
		listener, err = s.reserveListenBind.getOrNew(addr, func() (net.Listener, error) {
			return s.proxyListenBind(ctx, "tcp", addr)
		}, s.ListenBindReuseTimeout, s.ListenBindAcceptTimeout, s.Logger)
	} else {
		listener, err = s.proxyListenBind(ctx, "tcp", addr)
		if l, ok := listener.(setDeadline); ok && err == nil && s.ListenBindAcceptTimeout > 0 {
			l.SetDeadline(time.Now().Add(s.ListenBindAcceptTimeout))
		}
	}
	if err != nil {
		if err := sendReply(req.Conn, rejectedReply, nil); err != nil {
			return fmt.Errorf("failed to send reply: %v", err)
		}
		return fmt.Errorf("connect to %v failed: %w", req.DestinationAddr, err)
	}

	localAddr := listener.Addr()
	local, ok := localAddr.(*net.TCPAddr)
	if !ok {
		listener.Close()
		return fmt.Errorf("connect to %v failed: local address is %s://%s", req.DestinationAddr, localAddr.Network(), localAddr.String())
	}
	bind := address{IP: local.IP, Port: local.Port}
	if err := sendReply(req.Conn, grantedReply, &bind); err != nil {
		listener.Close()
		return fmt.Errorf("failed to send reply: %v", err)
	}

	conn, err := listener.Accept()
	if err != nil {
		listener.Close()
		if err := sendReply(req.Conn, rejectedReply, nil); err != nil {
			return fmt.Errorf("failed to send reply: %v", err)
		}
		return fmt.Errorf("connect to %v failed: %w", req.DestinationAddr, err)
	}
	listener.Close()

	remoteAddr := conn.RemoteAddr()
	local, ok = remoteAddr.(*net.TCPAddr)
	if !ok {
		conn.Close()
		return fmt.Errorf("connect to %v failed: remote address is %s://%s", req.DestinationAddr, remoteAddr.Network(), remoteAddr.String())
	}
	bind = address{IP: local.IP, Port: local.Port}
	if err := sendReply(req.Conn, grantedReply, &bind); err != nil {
		conn.Close()
		return fmt.Errorf("failed to send reply: %v", err)
	}

	var buf1, buf2 []byte
	if s.BytesPool != nil {
		buf1 = s.BytesPool.Get()
		buf2 = s.BytesPool.Get()
		defer func() {
			s.BytesPool.Put(buf1)
			s.BytesPool.Put(buf2)
		}()
	} else {
		buf1 = make([]byte, 32*1024)
		buf2 = make([]byte, 32*1024)
	}
	return tunnel(ctx, conn, req.Conn, buf1, buf2)
}

func (s *Server) proxyDial(ctx context.Context, network, address string) (net.Conn, error) {
	proxyDial := s.ProxyDial
	if proxyDial == nil {
		var dialer net.Dialer
		proxyDial = dialer.DialContext
	}
	return proxyDial(ctx, network, address)
}

func (s *Server) proxyListenBind(ctx context.Context, network, address string) (net.Listener, error) {
	proxyListenBind := s.ProxyListenBind
	if proxyListenBind == nil {
		var listenConfig net.ListenConfig
		proxyListenBind = listenConfig.Listen
	}
	return proxyListenBind(ctx, network, address)
}

func (s *Server) context() context.Context {
	if s.Context == nil {
		return context.Background()
	}
	return s.Context
}

// connContext is the context to serve conn with.
func (s *Server) connContext(conn net.Conn) context.Context {
	ctx := s.context()
	if s.ConnContext != nil {
		if connCtx := s.ConnContext(ctx, conn); connCtx != nil {
			return connCtx
		}
	}
	return ctx
}

// sendReply writes a reply at once, so that it takes one packet.
func sendReply(w io.Writer, resp reply, addr *address) error {
	_, err := w.Write(appendAddr([]byte{0, byte(resp)}, addr))
	return err
}

type request struct {
	Command         Command
	DestinationAddr *address
	Username        string
	Conn            net.Conn
}

type reserveListen struct {
	mut               sync.Mutex
	reservedListeners map[string]*reserved
}

type reserved struct {
	key   string
	base  net.Listener
	conns chan net.Conn
}

type holdListener struct {
	r      *reserved
	closed atomic.Bool
}

func (r *reserveListen) getOrNew(key string, newFunc func() (net.Listener, error), reuse, accept time.Duration, logger Logger) (net.Listener, error) {
	r.mut.Lock()
	defer r.mut.Unlock()

	reserve := r.reservedListeners[key]
	if reserve != nil {
		return &holdListener{r: reserve}, nil
	}

	listener, err := newFunc()
	if err != nil {
		return nil, err
	}
	reserve = &reserved{
		key:   key,
		base:  listener,
		conns: make(chan net.Conn),
	}
	if r.reservedListeners == nil {
		r.reservedListeners = map[string]*reserved{}
	}
	r.reservedListeners[key] = reserve

	if accept > 0 {
		_, ok := listener.(setDeadline)
		if !ok {
			accept = 0
			if logger != nil {
				logger.Println("reserve bind listener does not support SetDeadline, disabling accept timeout")
			}
		}
	}
	go func() {
		reserve.run(reuse, accept, logger)

		// Removed as it closes, for the next request to listen anew.
		r.mut.Lock()
		delete(r.reservedListeners, key)
		reserve.base.Close()
		r.mut.Unlock()
		close(reserve.conns)
	}()
	return &holdListener{r: reserve}, nil
}

type setDeadline interface {
	SetDeadline(t time.Time) error
}

func (r *reserved) run(reuse, accept time.Duration, logger Logger) {
	for {
		if accept > 0 {
			r.base.(setDeadline).SetDeadline(time.Now().Add(accept))
		}
		conn, err := r.base.Accept()
		if err != nil {
			if logger != nil {
				logger.Println("reserve bind listen accept error:", err)
			}
			return
		}

		select {
		case r.conns <- conn:
		case <-time.After(reuse):
			conn.Close()
			if logger != nil {
				logger.Println("reserve bind listen reuse timeout")
			}
			return
		}
	}
}

func (h *holdListener) Accept() (net.Conn, error) {
	if h.closed.Load() {
		return nil, net.ErrClosed
	}
	conn, ok := <-h.r.conns
	if !ok {
		h.closed.Store(true)
		return nil, net.ErrClosed
	}
	return conn, nil
}

func (h *holdListener) Close() error {
	if h.closed.Swap(true) {
		return net.ErrClosed
	}
	return nil
}

func (h *holdListener) Addr() net.Addr {
	return h.r.base.Addr()
}
